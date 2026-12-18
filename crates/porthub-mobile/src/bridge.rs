//! One platform VPN per process. Native code owns storage and never returns
//! an enrollment result containing credentials to the Flutter channel.
use crate::{
    enrollment::{Error, Pending, Profile},
    session,
};
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    sync::{LazyLock, Mutex},
};
use tokio::{
    runtime::Runtime,
    sync::{mpsc, watch},
};
static RT: LazyLock<Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
});
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
static LIVE: Mutex<Option<Live>> = Mutex::new(None);
struct Live {
    task: tokio::task::JoinHandle<()>,
    input: mpsc::Sender<Vec<u8>>,
    output: mpsc::Receiver<Vec<u8>>,
    state: watch::Receiver<Value>,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn command(op: &str, data: &str) -> Result<Value, Error> {
    match op {
        "preview" => {
            PENDING.lock().unwrap().take();
            let pending = RT.block_on(Pending::preview(data))?;
            let result = json!({"peer":pending.peer()});
            *PENDING.lock().unwrap() = Some(pending);
            Ok(result)
        }
        "cancel" => {
            PENDING.lock().unwrap().take();
            Ok(json!({}))
        }
        "enroll" => {
            let pending = PENDING.lock().unwrap().take().ok_or(Error::Expired)?;
            let profile = RT.block_on(pending.enroll())?;
            Ok(json!({"profile":profile}))
        }
        "start" => {
            let (dns, raw) = data.split_once('\n').ok_or(Error::InvalidResponse)?;
            let profile = Profile::decode(raw.as_bytes())?;
            let (input, rx) = mpsc::channel(256);
            let (tx, output) = mpsc::channel(256);
            let (status, state) = watch::channel(json!({"state":"connecting"}));
            let io = session::Io {
                input: rx,
                output: tx,
                status: status.clone(),
                upstream: dns.parse().ok(),
            };
            let mut guard = LIVE.lock().unwrap();
            guard.take();
            let task = RT.spawn(async move {
                if session::run(profile, io).await.is_err() {
                    status.send_replace(json!({"state":"disconnected","error":"unavailable"}));
                }
            });
            *guard = Some(Live {
                input,
                output,
                task,
                state,
            });
            Ok(json!({"state":"connecting"}))
        }
        "stop" => {
            LIVE.lock().unwrap().take();
            Ok(json!({"state":"disconnected"}))
        }
        "status" => Ok(LIVE
            .lock()
            .unwrap()
            .as_ref()
            .map(|l| l.state.borrow().clone())
            .unwrap_or(json!({"state":"disconnected"}))),
        _ => Err(Error::InvalidLink),
    }
}

// Safety contract in mobile/core.h. No borrowed pointer survives a call.
#[no_mangle]
unsafe extern "C" fn ph_command(op: *const c_char, data: *const c_char) -> *mut c_char {
    let result=command(CStr::from_ptr(op).to_str().unwrap_or_default(),CStr::from_ptr(data).to_str().unwrap_or_default())
        .unwrap_or_else(|e|json!({"error":match e{Error::Expired=>"expired",Error::Unavailable=>"unavailable",_=>"invalid"}}));
    CString::new(result.to_string()).unwrap().into_raw()
}
#[no_mangle]
unsafe extern "C" fn ph_free(ptr: *mut c_char) {
    use zeroize::Zeroize;
    CString::from_raw(ptr).into_bytes_with_nul().zeroize();
}
#[no_mangle]
unsafe extern "C" fn ph_send(data: *const u8, len: usize) {
    if !(20..=1380).contains(&len) {
        return;
    }
    if let Some(l) = LIVE.lock().unwrap().as_ref() {
        let _ = l
            .input
            .try_send(std::slice::from_raw_parts(data, len).to_vec());
    }
}
#[no_mangle]
unsafe extern "C" fn ph_recv(dst: *mut u8, capacity: usize) -> usize {
    if let Some(l) = LIVE.lock().unwrap().as_mut() {
        if let Ok(p) = l.output.try_recv() {
            if p.len() <= capacity {
                std::ptr::copy_nonoverlapping(p.as_ptr(), dst, p.len());
                return p.len();
            }
        }
    }
    0
}
