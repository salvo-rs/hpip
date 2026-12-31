pub mod config;
pub mod encoding;
pub mod error;
pub mod fuzzing;
mod handler;
mod hoops;
mod http_cache;
pub mod options;
mod port;
pub mod request_lifecycle;
pub mod tls;
pub mod util;

#[cfg(test)]
mod shutdown_tests;
#[cfg(test)]
mod test_support;

use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use config::AppConfig;
use error::Error;
use options::Options;
use salvo::conn::tcp::{DynTcpAcceptor, DynTcpAcceptors, ToDynTcpAcceptor};
use salvo::prelude::*;

pub fn run_cli() -> i32 {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime");

    rt.block_on(async {
        if let Err(err) = result_main().await {
            eprintln!("{}", err.0);
            1
        } else {
            0
        }
    })
}

async fn result_main() -> Result<(), Error> {
    let mut opts = Options::parse()?;
    let _instance_temp = InstanceTemp::create(&opts.temp_directory.1)?;

    let generated_tls = if opts.generate_tls {
        Some(tls::generate_tls_config()?)
    } else {
        None
    };

    let generated_auth_paths = opts.generate_path_auth.clone();
    for path in mem::take(&mut opts.generate_path_auth) {
        opts.path_auth_data
            .insert(path, Some(generate_auth_data()?));
    }

    let config = Arc::new(AppConfig::new(&opts));

    // Build router
    let router = build_router(config.clone());

    // Determine port
    let port = if let Some(p) = opts.port {
        p
    } else {
        port::find_port(
            opts.bind_address,
            util::PORT_SCAN_LOWEST,
            util::PORT_SCAN_HIGHEST,
        )
        .await
        .ok_or_else(|| Error("Starting server: no free ports".into()))?
    };

    // Print startup info
    if opts.loglevel < options::LogLevel::NoStartup {
        if opts.log_colour {
            use colored::Colorize;
            print!(
                "Hosting \"{}\" on port {}",
                opts.hosted_directory.0.bold(),
                port.to_string().bold()
            );
        } else {
            print!("Hosting \"{}\" on port {}", opts.hosted_directory.0, port);
        }
        if opts.bind_address != IpAddr::from([0, 0, 0, 0]) {
            print!(" under address {}", opts.bind_address);
        }
        print!(" with");
        match opts.tls_data.as_ref() {
            Some(((id, _), _)) => print!(" TLS certificate from \"{}\"", id),
            None if opts.generate_tls => print!(" generated self-signed TLS certificate"),
            None => print!("out TLS"),
        }
        println!(
            " and {} authentication...",
            if opts.path_auth_data.is_empty() {
                "no"
            } else {
                "basic"
            }
        );

        let scheme = if opts.tls_data.is_some() || opts.generate_tls {
            "https"
        } else {
            "http"
        };
        if opts.bind_address.is_unspecified() {
            if let Ok(ifas) = local_ip_address::list_afinet_netifas() {
                for (_name, ip) in &ifas {
                    match ip {
                        IpAddr::V4(v4) => println!("  {}://{}:{}", scheme, v4, port),
                        IpAddr::V6(v6) => println!("  {}://[{}]:{}", scheme, v6, port),
                    }
                }
            }
        } else {
            match opts.bind_address {
                IpAddr::V4(v4) => println!("  {}://{}:{}", scheme, v4, port),
                IpAddr::V6(v6) => println!("  {}://[{}]:{}", scheme, v6, port),
            }
        }

        if let Some(band) = opts.request_bandwidth {
            println!("Requests limited to {}B/s.", band);
        }

        for (ext, mime_type) in &opts.mime_type_overrides {
            match ext.to_string_lossy().as_ref() {
                "" => println!("Serving files with no extension as {}.", mime_type),
                ext => println!("Serving files with .{} extension as {}.", ext, mime_type),
            }
        }
    }

    if !generated_auth_paths.is_empty() && opts.loglevel < options::LogLevel::NoAuth {
        println!("Generated basic authentication credentials:");
        for (path, creds) in &opts.path_auth_data {
            if !generated_auth_paths.contains(path) {
                continue;
            }
            if let Some(ad) = creds {
                let mut itr = ad.split(':');
                let user = itr.next().unwrap_or("");
                let pass = itr.next().unwrap_or("");
                println!("  /{}\t{}\t{}", path, user, pass);
            } else {
                println!("  /{}\t(disabled)", path);
            }
        }
    }

    if opts.loglevel < options::LogLevel::NoStartup {
        println!("Ctrl-C to stop.");
        println!();
    }

    let bind_addr = std::net::SocketAddr::new(opts.bind_address, port);

    // Start the server
    let listener = TcpListener::new(bind_addr);
    let tls_config = if let Some(((_, identity), password)) = &opts.tls_data {
        Some(tls::load_identity(identity, password)?)
    } else {
        generated_tls
    };
    let acceptor: Box<dyn DynTcpAcceptor> = if let Some(tls_config) = tls_config {
        Box::new(ToDynTcpAcceptor(
            listener
                .rustls(tls_config)
                .try_bind()
                .await
                .map_err(|e| Error(format!("Starting TLS listener: {e}")))?,
        ))
    } else {
        Box::new(ToDynTcpAcceptor(
            listener
                .try_bind()
                .await
                .map_err(|e| Error(format!("Starting listener: {e}")))?,
        ))
    };

    // Spawn cache pruning task if needed
    let config_prune = config.clone();
    let prune_task = if opts.encoded_prune.is_some() {
        let interval = config.prune_interval;
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                let work_config = config_prune.clone();
                if let Some(job) = config_prune.spawn_blocking(move || work_config.prune()) {
                    let _ = job.await;
                }
            }
        }))
    } else {
        None
    };

    // Graceful shutdown on Ctrl-C
    let server = Server::new(DynTcpAcceptors::new(vec![acceptor]));
    let server_handle = server.handle();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            server_handle.stop_graceful(Some(std::time::Duration::from_secs(30)));
        }
    });
    let result = server.try_serve(router).await;
    signal_task.abort();
    let _ = signal_task.await;
    if let Some(task) = prune_task {
        task.abort();
        let _ = task.await;
    }

    config.drain_blocking_jobs().await;
    config.clean_temp_dirs(&opts.temp_directory, opts.generate_tls);
    result.map_err(|e| Error(format!("Serving requests: {e}")))
}

/// Own only the directory created exclusively for this process instance.
pub(crate) struct InstanceTemp(std::path::PathBuf);

impl InstanceTemp {
    pub(crate) fn create(path: &std::path::Path) -> Result<Self, Error> {
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder
            .create(path)
            .map_err(|e| Error(format!("Creating private temporary directory: {e}")))?;
        Ok(Self(path.to_owned()))
    }
}

impl Drop for InstanceTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Middleware that injects the AppConfig into the Depot.
pub(crate) struct InjectConfig {
    pub(crate) config: Arc<AppConfig>,
}

#[handler]
impl InjectConfig {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let Some(_request) = self.config.requests.enter() else {
            self.config.metrics.record_service_unavailable();
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            ctrl.skip_rest();
            return;
        };
        depot.insert_typed(self.config.clone());
        ctrl.call_next(req, depot, res).await;
    }
}

pub fn build_router(config: Arc<AppConfig>) -> Router {
    let inject = InjectConfig {
        config: config.clone(),
    };

    let webdav_level = config.webdav;

    let mut router = Router::new()
        .hoop(inject)
        .hoop(hoops::logging::LoggingHoop)
        .hoop(hoops::additional_headers::AdditionalHeadersHoop);

    // Add DAV header for WebDAV mode
    if webdav_level >= options::WebDavLevel::MkColMoveOnly {
        router = router.hoop(DavHeaderHoop);
    }

    router = router.push(handler::add_methods(Router::with_path("{**rest}"), &config));

    handler::add_methods(router, &config)
}

/// Hoop to add the DAV: 1 header to all responses
struct DavHeaderHoop;

#[handler]
impl DavHeaderHoop {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        ctrl.call_next(req, depot, res).await;
        res.headers_mut().insert("DAV", "1".parse().unwrap());
    }
}

/// Generate random username:password auth credentials using the OS CSPRNG.
fn generate_auth_data() -> Result<String, Error> {
    const USERNAME_SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const PASSWORD_SET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~!@#$%^&*()_+`-=[]{}|;',./<>?";

    struct RandomBytes {
        buf: [u8; 64],
        pos: usize,
    }

    impl RandomBytes {
        fn new() -> Self {
            Self {
                buf: [0; 64],
                pos: 64,
            }
        }

        fn next_u8(&mut self) -> Result<u8, Error> {
            if self.pos >= self.buf.len() {
                getrandom::fill(&mut self.buf)
                    .map_err(|e| Error(format!("Generating authentication credentials: {e}")))?;
                self.pos = 0;
            }
            let byte = self.buf[self.pos];
            self.pos += 1;
            Ok(byte)
        }

        fn uniform_below(&mut self, upper_bound: usize) -> Result<usize, Error> {
            debug_assert!((1..=256).contains(&upper_bound));
            let upper = upper_bound as u16;
            let threshold = 256 - (256 % upper);
            loop {
                let candidate = u16::from(self.next_u8()?);
                if candidate < threshold {
                    return Ok((candidate % upper) as usize);
                }
            }
        }
    }

    let mut rng = RandomBytes::new();
    let username_len = rng.uniform_below(12 - 6)? + 6;
    let password_len = rng.uniform_below(25 - 10)? + 10;

    let mut res = String::with_capacity(username_len + 1 + password_len);
    for _ in 0..username_len {
        res.push(USERNAME_SET[rng.uniform_below(USERNAME_SET.len())?] as char);
    }
    res.push(':');
    for _ in 0..password_len {
        res.push(PASSWORD_SET[rng.uniform_below(PASSWORD_SET.len())?] as char);
    }
    Ok(res)
}

#[cfg(test)]
mod auth_gen_tests {
    use super::*;

    #[test]
    fn generated_credentials_use_expected_charset_lengths_and_entropy() {
        const USERNAME_SET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const PASSWORD_SET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~!@#$%^&*()_+`-=[]{}|;',./<>?";

        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..32 {
            let generated = generate_auth_data().unwrap();
            let (user, pass) = generated.split_once(':').unwrap();
            assert!((6..12).contains(&user.len()), "user len {}", user.len());
            assert!((10..25).contains(&pass.len()), "pass len {}", pass.len());
            assert!(user.bytes().all(|b| USERNAME_SET.contains(&b)));
            assert!(pass.bytes().all(|b| PASSWORD_SET.contains(&b)));
            assert!(!pass.contains(':'));
            seen.insert(generated);
        }
        assert_eq!(seen.len(), 32);
    }
}
