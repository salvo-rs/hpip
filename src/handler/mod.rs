use salvo::prelude::Router;
use salvo::routing::filters::MethodFilter;

use crate::config::AppConfig;
use crate::options::WebDavLevel;

pub mod archive;
pub mod delete;
pub mod get;
pub mod head;
pub mod options_handler;
pub mod put;
mod read_snapshot;
mod representation;
pub mod rfsapi;
pub mod webdav;

#[cfg(test)]
mod content_version_tests;

// Each entry binds one verb to its enablement condition and its handler.
// Both the root and the wildcard router use the same set as OPTIONS.
type MethodRoute = (&'static str, bool, fn(Router) -> Router);

fn methods(config: &AppConfig) -> [MethodRoute; 11] {
    let write = config.writes_temp_dir.is_some();
    let dav = config.webdav == WebDavLevel::All;
    let move_or_create = write && config.webdav >= WebDavLevel::MkColMoveOnly;
    [
        ("OPTIONS", true, |r| {
            r.goal(options_handler::describe_methods)
        }),
        ("GET", true, |r| r.goal(get::handle_get)),
        ("HEAD", true, |r| r.goal(head::handle_head)),
        ("POST", config.archives, |r| {
            r.goal(archive::handle_post_archive)
        }),
        ("PUT", write, |r| r.goal(put::handle_put)),
        ("DELETE", write, |r| r.goal(delete::handle_delete)),
        ("PROPFIND", dav, |r| r.goal(webdav::handle_propfind)),
        ("PROPPATCH", dav && write, |r| {
            r.goal(webdav::handle_proppatch)
        }),
        ("MKCOL", move_or_create, |r| r.goal(webdav::handle_mkcol)),
        ("COPY", dav && write, |r| r.goal(webdav::handle_copy)),
        ("MOVE", move_or_create, |r| r.goal(webdav::handle_move)),
    ]
}

pub fn add_methods(mut router: Router, config: &AppConfig) -> Router {
    for (name, enabled, register) in methods(config) {
        let method = name.parse().expect("static HTTP method");
        let route = Router::new().filter(MethodFilter::new(method));
        router = router.push(if enabled {
            register(route)
        } else {
            route.goal(options_handler::describe_methods)
        });
    }
    router
}

fn allowed_methods(config: &AppConfig) -> String {
    methods(config)
        .into_iter()
        .filter_map(|(name, enabled, _)| enabled.then_some(name))
        .collect::<Vec<_>>()
        .join(", ")
}
