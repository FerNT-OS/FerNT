//! Wireless hardware found at boot: Wi-Fi cards on PCI and Bluetooth
//! controllers on USB, identified by `fernt_wireless::ids`. They appear in
//! the boot log and the device list (Device Manager, quick settings) with
//! their real names even while FerNT has no driver for them.

use crate::sync::IrqSpinLock;
use crate::{kprintln, pci};
use alloc::string::String;
use alloc::vec::Vec;
use fernt_wireless::ids::{self, Family};

#[derive(Clone)]
pub struct Found {
    pub bluetooth: bool,
    pub name: String,
    pub hardware_id: String,
    pub location: String,
}

static FOUND: IrqSpinLock<Vec<Found>> = IrqSpinLock::new(Vec::new());

/// The name of a PCI function if it is a Wi-Fi card.
pub fn pci_name(d: &pci::Device) -> Option<String> {
    match ids::wifi_chip(d.vendor, d.device) {
        Some(c) => Some(String::from(c.name)),
        None if ids::is_wifi_class(d.class, d.subclass) => {
            Some(alloc::format!("Wireless network adapter {:04x}:{:04x}", d.vendor, d.device))
        }
        None => None,
    }
}

/// Logs the Wi-Fi cards among the PCI functions.
pub fn scan_pci(devs: &[pci::Device]) {
    for d in devs {
        let Some(name) = pci_name(d) else { continue };
        // The OpenBSD iwm driver (via the BSD layer) covers the Intel
        // 8000/9000 generations; the AX generations have no driver yet.
        let driver = match ids::wifi_chip(d.vendor, d.device).map(|c| c.family) {
            Some(Family::Iwl8000 | Family::Iwl9000) => "driver: OpenBSD iwm via the BSD layer",
            Some(_) => "no FerNT driver yet",
            None => "unknown Wi-Fi chip, no FerNT driver yet",
        };
        kprintln!("wifi: {} ({:04x}:{:04x}) at {}: {}", name, d.vendor, d.device, d.addr, driver);
        FOUND.lock().push(Found {
            bluetooth: false,
            name,
            hardware_id: alloc::format!("PCI\\VEN_{:04X}&DEV_{:04X}", d.vendor, d.device),
            location: alloc::format!("PCI {}", d.addr),
        });
    }
}

/// Records a USB device if it is a Bluetooth controller; `class` is the
/// device's class triple, or its first interface's when the device defers
/// to its interfaces. True if it was one.
pub fn usb_device(vid: u16, pid: u16, class: (u8, u8, u8), location: &str) -> bool {
    let Some(chip) = ids::bt_chip(vid, pid, class) else { return false };
    kprintln!("bluetooth: {} ({:04x}:{:04x}) on USB {}: HCI controller", chip.name, vid, pid, location);
    let mut f = FOUND.lock();
    f.retain(|x| !(x.bluetooth && x.location == location));
    f.push(Found {
        bluetooth: true,
        name: String::from(chip.name),
        hardware_id: alloc::format!("USB\\VID_{vid:04X}&PID_{pid:04X}"),
        location: String::from(location),
    });
    true
}

/// Forgets a Bluetooth controller that was unplugged.
pub fn usb_gone(location: &str) {
    FOUND.lock().retain(|x| !(x.bluetooth && x.location == location));
}

/// Bluetooth controllers currently attached (Wi-Fi cards are listed with
/// the PCI functions).
pub fn bluetooth() -> Vec<Found> {
    FOUND.lock().iter().filter(|f| f.bluetooth).cloned().collect()
}
