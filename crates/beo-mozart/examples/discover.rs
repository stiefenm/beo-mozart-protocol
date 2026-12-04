use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::collections::HashSet;
use std::time::Duration;

fn main() {
    let daemon = ServiceDaemon::new().expect("failed to create mDNS daemon");
    let receiver = daemon
        .browse("_beocore._tcp.local.")
        .expect("failed to browse _beocore._tcp");

    println!("Searching for B&O Mozart speakers on the network...\n");

    let mut seen = HashSet::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);

    while std::time::Instant::now() < deadline {
        match receiver.recv_timeout(Duration::from_secs(1)) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let name = info.get_fullname().to_string();
                if seen.contains(&name) {
                    continue;
                }
                seen.insert(name);

                let addrs: Vec<_> = info.get_addresses().iter().collect();
                let ip = addrs
                    .iter()
                    .find(|a| a.is_ipv4())
                    .or(addrs.first())
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "?".into());

                let jid = info
                    .get_properties()
                    .iter()
                    .find(|p| p.key() == "jid")
                    .map(|p| p.val_str().to_string())
                    .unwrap_or_else(|| "?".into());

                let friendly = info.get_hostname().trim_end_matches('.').to_string();

                println!("  {} ({})", friendly, ip);
                println!("  JID: {}", jid);
                println!();
            }
            Ok(ServiceEvent::SearchStarted(_)) => {}
            Ok(_) => {}
            Err(_) => {}
        }
    }

    if seen.is_empty() {
        println!("No speakers found. Are your B&O devices on the same network?");
    } else {
        println!("Found {} speaker(s).", seen.len());
    }

    daemon.shutdown().ok();
}
