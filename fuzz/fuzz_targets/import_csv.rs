//! An imported CSV file is written by whoever sent it (ARCHITECTURE 3.3): reading it must never
//! panic, hang or grow without bound, and what it gives must hold together ([`Import::check`]),
//! also after it is placed into a folder and compared with connections my-cm has.
#![no_main]

use libfuzzer_sys::fuzz_target;
use my_cm_import::{Import, NameSet, csv};

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = csv::import(data) {
        settle(import);
    }
});

fn settle(mut import: Import) {
    assert_eq!(import.check(), Ok(()));
    import.place_into(&NameSet::from_names(["web", "Prod", "db (2)"]));
    let existing: Vec<_> = import
        .connections
        .iter()
        .take(2)
        .map(|c| c.connection.clone())
        .collect();
    import.skip_present(&existing);
    assert_eq!(import.check(), Ok(()));
}
