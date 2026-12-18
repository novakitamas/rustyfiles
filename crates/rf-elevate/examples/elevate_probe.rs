//! Tries the parts of the helper that need no administrator rights: who the user is, whether the task is there, and that a helper
//! started from anywhere but Program Files is not believed (`serve` from target\debug answers, the app refuses it).
//! `cargo run -p rf-elevate --example elevate_probe` (builds the helper first: `cargo build -p rf-elevate`).
//!
//! With the administrator switch ON (Settings, Advanced; the helper installed in Program Files), the file table request can be tried
//! by hand: `cargo run -p rf-elevate --example elevate_probe -- mft D` asks the helper for the file table of `D:` (a fixed local NTFS
//! drive: a hard disk shows the gain, an SSD does not) and prints what came back: the number of names, folders, bytes, the time,
//! and the entries of the volume's top folder. It reads only; it can be stopped with Ctrl+C at any time (the helper notices the closed
//! pipe and stops reading). A bad letter, a network drive or a drive that is not NTFS gets an error from the helper, not a table.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "mft") {
        return probe_mft(args.get(i + 1).map(|s| s.as_str()));
    }
    let sid = rf_elevate::win::user_sid();
    println!("user: {sid:?}");
    println!("this process elevated: {}", rf_elevate::win::is_elevated());
    println!("installed copy would be: {}", rf_elevate::win::installed_exe().display());
    let Some(sid) = sid else { return };
    println!("task there: {}", rf_elevate::win::task_exists(&sid));
    println!("call without a helper: {:?}", rf_elevate::win::call(&rf_elevate::Request::Version));

    // a helper from target\debug, as a program squatting on the pipe would be
    let exe = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join(rf_elevate::EXE_NAME);
    let mut child = std::process::Command::new(&exe).arg("serve").spawn().expect("the helper beside (cargo build -p rf-elevate)");
    std::thread::sleep(std::time::Duration::from_millis(500));
    println!("call to a helper outside Program Files: {:?}", rf_elevate::win::call(&rf_elevate::Request::Version));
    let _ = child.kill();
}

/// `mft <letter>`: one request for a file table, with the numbers printed.
fn probe_mft(letter: Option<&str>) {
    // the same strict reading the helper does: one capital letter, nothing else
    let Some(rf_elevate::Request::Mft(letter)) = letter.and_then(|l| rf_elevate::Request::parse(&format!("mft {l}"))) else {
        println!("usage: elevate_probe mft <one capital drive letter>, for example: mft D");
        return;
    };
    println!("helper version in this build: {}, asking for the file table of {letter}: ...", rf_elevate::HELPER_VERSION);
    println!("version question first: {:?}", rf_elevate::win::call(&rf_elevate::Request::Version));
    let (mut links, mut dirs, mut bytes, mut top) = (0u64, 0u64, 0u64, Vec::new());
    // the top folder's folders and how many names came from inside each (a folder the user cannot list comes with none: helper 4+)
    let mut top_dirs: Vec<(u32, String)> = Vec::new();
    let mut inside: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let started = std::time::Instant::now();
    let mut last_report = started;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let r = rf_elevate::win::call_mft(
        letter,
        &cancel,
        |l| {
            links += 1;
            dirs += l.dir as u64;
            bytes += l.size;
            // the volume's root folder is record 5
            if l.parent == 5 && top.len() < 15 {
                top.push(format!("{}{}", l.name, if l.dir { "\\" } else { "" }));
            }
            if l.parent == 5 && l.dir {
                top_dirs.push((l.record, l.name.to_string()));
            }
            *inside.entry(l.parent).or_default() += 1;
        },
        |n, bytes| {
            if last_report.elapsed().as_secs() >= 2 {
                println!("  {n} entries, {:.2} GB so far ({:.1} s)", bytes as f64 / 1e9, started.elapsed().as_secs_f32());
                last_report = std::time::Instant::now();
            }
        },
    );
    match r {
        Ok(n) => {
            println!("done in {:.2} s: {n} names, {dirs} of them folders, {:.2} GB in files (a hard-linked file once per name)", started.elapsed().as_secs_f32(), bytes as f64 / 1e9);
            println!("top folder: {}", top.join("  "));
            for (record, name) in &top_dirs {
                println!("  {name}\\: {} names directly inside", inside.get(record).copied().unwrap_or(0));
            }
        }
        Err(e) => println!("no table after {:.2} s: {e:?}  (BadMagic = an old helper: turn the switch off and on to replace it; Helper(1) = not a fixed NTFS drive, Helper(2) = could not read it)", started.elapsed().as_secs_f32()),
    }
}
