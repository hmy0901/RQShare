//! Generated Protobuf wire types for Google Nearby Connections, UKEY2,
//! SecureMessage, DeviceToDevice, and Quick Share (Nearby Sharing).

pub mod connections {
    include!(concat!(env!("OUT_DIR"), "/location.nearby.connections.rs"));
}

pub mod securegcm {
    include!(concat!(env!("OUT_DIR"), "/securegcm.rs"));
}

pub mod securemessage {
    include!(concat!(env!("OUT_DIR"), "/securemessage.rs"));
}

pub mod sharing {
    include!(concat!(env!("OUT_DIR"), "/sharing.nearby.rs"));
}
