"use strict";

window.addEventListener("DOMContentLoaded", function() {
  const SUPPORTED_TYPES = ["Files", "application/x-moz-file"];

  let body = document.getElementsByTagName("body")[0];
  const max_active = 4;
  const file_upload = document.querySelector("input[type=file]");
  const upload_list = document.createElement("dl");
  const status = document.createElement("span");
  const cancel = document.createElement("button");
  const errors = document.createElement("details");
  const summary = document.createElement("summary");
  const clear = document.createElement("button");
  const messages = document.createElement("pre");
  let current = null;

  cancel.type = clear.type = "button";
  cancel.innerText = "Cancel uploads";
  clear.innerText = "Clear errors";
  clear.onclick = () => {
    messages.textContent = "";
    errors.hidden = true;
  };
  cancel.hidden = errors.hidden = true;
  errors.append(summary, messages, clear);
  file_upload.parentElement.append(status, cancel, errors, upload_list);
  cancel.onclick = () => {
    const batch = current;
    if(!batch) return;
    current = null;
    batch.queue.length = 0;
    for(const request of batch.active) request.abort();
    upload_list.replaceChildren();
    cancel.hidden = true;
    status.innerText = " Upload cancelled";
  };

  // Concurrent transfers share a bounded set of live requests and progress rows.
  // Late directory callbacks from a cancelled batch cannot join its successor.
  function discover(callback) {
    if(!current) {
      current = {active: new Set(), queue: [], next: 0, pending: 0, failed: 0, uploaded: 0};
      cancel.hidden = false;
    }
    const batch = current;
    ++batch.pending;
    try {
      callback(batch);
    } catch(error) {
      report_error(batch, "file selection", error);
    } finally {
      --batch.pending;
      pump(batch);
    }
  }

  function report_error(batch, name, error) {
    ++batch.failed;
    errors.hidden = false;
    errors.open = true;
    summary.innerText = batch.failed + " upload error(s) in this batch";
    // Keep a bounded history, including failures from the preceding batch.
    messages.textContent = (name + ": " + String(error).slice(0, 512) + "\n" + messages.textContent).slice(0, 8192);
  }

  function pump(batch) {
    if(batch !== current) return;
    while(batch.active.size < max_active && batch.next < batch.queue.length) {
      const {path, file} = batch.queue[batch.next];
      batch.queue[batch.next++] = null;
      start_upload(batch, path, file);
    }
    if(batch.next === batch.queue.length) batch.next = batch.queue.length = 0;
    const remaining = batch.active.size + batch.queue.length - batch.next;
    status.innerText = remaining ? " " + remaining + " remaining " : "";
    if(!remaining && !batch.pending) {
      current = null;
      cancel.hidden = true;
      if(batch.uploaded && !batch.failed)
        window.location.reload();
    }
  }

  let url = document.location.pathname;
  if(!url.endsWith("/"))
    url += "/";

  body.addEventListener("dragover", function(ev) {
    if(SUPPORTED_TYPES.find(function(el) {
      return (ev.dataTransfer.types.contains || ev.dataTransfer.types.includes).call(ev.dataTransfer.types, el);
    }))
      ev.preventDefault();
  });

  body.addEventListener("drop", function(ev) {
    if(SUPPORTED_TYPES.find(function(el) {
      return (ev.dataTransfer.types.contains || ev.dataTransfer.types.includes).call(ev.dataTransfer.types, el);
    })) {
      ev.preventDefault();
      process_transfer(ev.dataTransfer);
    }
  });

  body.addEventListener("paste", function(ev) {
    if(ev.target.tagName != "INPUT" && (ev.clipboardData || window.clipboardData).files.length) {
      ev.preventDefault();
      process_transfer(ev.clipboardData || window.clipboardData);
    }
  });

  function process_transfer(transfer) {
    discover(batch => {
      const items = Array.from(transfer.items || []).filter(item => item.kind === "file");
      if(items.length) {
        for(const item of items) {
          try {
            const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
            if(entry) {
              recurse_upload(batch, entry);
            } else {
              const file = item.getAsFile && item.getAsFile();
              if(!file) throw new Error("No file available from the transfer item");
              batch.queue.push({path: url + encodeURIComponent(file.name), file});
            }
          } catch(error) {
            report_error(batch, "a dropped file", error);
          }
        }
      } else {
        enqueue_files(batch, transfer.files || []);
      }
    });
  }

  function enqueue_files(batch, files) {
    for(const file of files)
      batch.queue.push({path: url + encodeURIComponent(file.name), file});
  }

  file_upload.addEventListener("change", function() {
    discover(batch => enqueue_files(batch, file_upload.files));
    file_upload.value = "";
  });

  function start_upload(batch, req_url, file) {
    let filename_line = document.createElement("dt");
    filename_line.innerText = file.name;
    upload_list.appendChild(filename_line)

    let progress_progress_label = document.createElement("label");
    let progress_progress_desc  = document.createElement("span");
    let progress_progress       = document.createElement("progress");
    progress_progress.value = 0;
    progress_progress_label.appendChild(progress_progress);
    progress_progress_label.appendChild(document.createTextNode(" "));
    progress_progress_desc.innerText = "pending";
    progress_progress_label.appendChild(progress_progress_desc);

    let progress_speed = document.createElement("span");
    let progress_speed_text = document.createTextNode("?");
    progress_speed.appendChild(progress_speed_text);
    progress_speed.appendChild(document.createTextNode("/s"));

    let progress_time = document.createElement("span");
    progress_speed.appendChild(progress_time);

    let progress_line     = document.createElement("dd");
    progress_line.appendChild(progress_progress_label);
    progress_line.appendChild(document.createTextNode(" "));
    progress_line.appendChild(progress_speed);
    progress_line.appendChild(document.createTextNode(" "));
    progress_line.appendChild(progress_time);
    upload_list.appendChild(progress_line)

    const request = new XMLHttpRequest();
    batch.active.add(request);
    function complete(error) {
      if(!batch.active.delete(request) || batch !== current) return;
      filename_line.remove();
      progress_line.remove();
      if(error)
        report_error(batch, file.name, error);
      else
        ++batch.uploaded;
      queueMicrotask(() => pump(batch));
    }
    request.addEventListener("loadend", () => {
      const ok = request.status >= 200 && request.status < 300;
      complete(ok ? null : request.response || "Upload failed (HTTP " + request.status + ")");
    });

    let start = 0;
    request.upload.addEventListener("loadstart", function(e) {
      start = e.timeStamp;
    });
    let prog = function(e) {
      if(e.lengthComputable) {
        progress_progress.value = e.loaded;
        progress_progress.max   = e.total;

        let elapsed = (e.timeStamp - start) / 1000; // s
        if(elapsed > 0.1) {
          let speed = e.loaded / elapsed;
          progress_progress_desc.innerText = human_readable_size(e.loaded) + "/" + human_readable_size(e.total);
          progress_speed_text.data         = human_readable_size(speed);
          progress_time.innerText          = hms(elapsed) + "/" + hms(e.total / speed);
        }
      } else {
        progress_progress.removeAttribute("value");
        progress_progress_desc.innerText = "uploading";
        request.upload.removeEventListener("progress", prog);
      }
    };
    request.upload.addEventListener("progress", prog);

    try {
      request.open("PUT", req_url);
      if(file.lastModified)
        request.setRequestHeader("X-Last-Modified", file.lastModified);
      request.send(file);
    } catch(error) {
      complete(error);
    }
  }

  function recurse_upload(batch, entry) {
    if(batch !== current) return;
    ++batch.pending;
    let settled = false;
    function finish(error) {
      if(settled || batch !== current) return;
      settled = true;
      if(error) report_error(batch, entry.fullPath, error);
      --batch.pending;
      pump(batch);
    }
    try {
      if(entry.isFile) {
        function ready(file) {
          if(settled || batch !== current) return;
          try {
            const path = url + entry.fullPath.split("/").filter(Boolean).map(encodeURIComponent).join("/");
            batch.queue.push({path, file});
            finish();
          } catch(error) {
            finish(error);
          }
        }
        if(entry.file)
          entry.file(ready, finish);
        else
          Promise.resolve(entry.getFile()).then(ready, finish);
      } else {
        const reader = entry.createReader();
        function read() {
          try {
            reader.readEntries(entries => {
              if(settled || batch !== current) return;
              for(const child of entries) recurse_upload(batch, child);
              if(entries.length) read();
              else finish();
            }, finish);
          } catch(error) {
            finish(error);
          }
        }
        read();
      }
    } catch(error) {
      finish(error);
    }
  }

  // Ported from util::HumanReadableSize
  const LN_KIB = Math.LN2 * 10; // 1024f64.ln()
  function human_readable_size(num) {
    let exp = Math.min(Math.max(Math.trunc(Math.log(num) / LN_KIB), 0), 8);

    let val = num / Math.pow(2, exp * 10);

    return ((exp > 0) ? Math.round(val * 10) / 10 : Math.round(val)) + " "
           + ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"][Math.trunc(Math.max(exp, 0))];
  }

  function hms(seconds) {
    let h = Math.trunc(seconds / 3600);
    let m = Math.trunc((seconds % 3600) / 60);
    let s = Math.trunc(seconds % 60);

    if(h)
      return h + ":" + String(m).padStart(2, '0') + ":" + String(s).padStart(2, '0');
    else if(m)
      return m + ":" + String(s).padStart(2, '0');
    else
      return seconds.toFixed(1) + "s";
  }
});
