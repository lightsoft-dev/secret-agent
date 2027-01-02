//! The whole path with no network: a phone sets up a vault, a computer
//! enrolls, an agent's request is approved for 15 minutes, and the lease
//! ends. The "hub" is just the values passed between the two sides, which is
//! all a real hub ever holds.

use secret_agent_core::{
    encoding::canonical_json,
    keys::{EncKeyPair, SignKeyPair},
    lease::{Delivery, Lease, Mode},
    recovery::RecoveryCode,
    vault::{UserMasterKey, VaultKey},
    Error,
};

const NOW: u64 = 1_800_000_000;

fn lease(computer: &str, minutes: u64, max_uses: Option<u32>) -> Lease {
    Lease {
        lease_id: "lease-1".into(),
        vault_id: "personal".into(),
        secret_id: "stripe.prod".into(),
        computer_id: computer.into(),
        session_id: "claude-c7a2".into(),
        mode: Mode::Http,
        target: "api.stripe.com".into(),
        issued_at: NOW,
        expires_at: NOW + minutes * 60,
        max_uses,
        header: None,
        item: None,
        ahead: false,
        hosts: None,
    }
}

#[test]
fn access_opened_ahead_covers_the_policy_and_no_more() {
    let w = setup();
    let open = |lease: Lease| approve(&w, lease).open(&w.device, "atlas", &w.phone_sign.public(), NOW + 5).unwrap();
    let ahead = |mode, hosts: Option<Vec<String>>| Lease { mode, hosts, ahead: true, target: "".into(), session_id: "".into(), ..lease("atlas", 15, None) };

    let mut http = open(ahead(Mode::Http, Some(vec!["api.stripe.com".into()])));
    assert!(http.lease().covers(Mode::Http, "api.stripe.com", "any-session"));
    assert!(http.use_for(Mode::Http, "api.stripe.com", NOW + 10).is_ok());
    assert_eq!(http.use_for(Mode::Http, "evil.example", NOW + 10).unwrap_err(), Error::NotAllowed);
    assert_eq!(http.use_for(Mode::Run, "api.stripe.com", NOW + 10).unwrap_err(), Error::NotAllowed);
    assert_eq!(http.use_for(Mode::Http, "api.stripe.com", NOW + 15 * 60).unwrap_err(), Error::Expired);

    // No host limit is said outright; a lease that leaves the hosts out allows none.
    assert!(open(ahead(Mode::Http, Some(vec![]))).use_for(Mode::Http, "anywhere.example", NOW + 10).is_ok());
    assert_eq!(open(ahead(Mode::Http, None)).use_for(Mode::Http, "anywhere.example", NOW + 10).unwrap_err(), Error::NotAllowed);
    assert!(open(ahead(Mode::Run, None)).use_for(Mode::Run, "any command", NOW + 10).is_ok());

    // An ordinary lease keeps its bytes and its session, and cannot be turned into an open one.
    let plain = lease("atlas", 15, None);
    let text = canonical_json(&plain).unwrap();
    assert!(!text.contains("ahead") && !text.contains("hosts"));
    assert!(!plain.covers(Mode::Http, "api.stripe.com", "another-session"));
    let mut forged = approve(&w, plain);
    forged.lease.ahead = true;
    assert!(forged.open(&w.device, "atlas", &w.phone_sign.public(), NOW + 5).is_err());
}

struct World {
    phone_enc: EncKeyPair,
    phone_sign: SignKeyPair,
    device: EncKeyPair,
    // What the hub stores: ciphertext only.
    umk_wrap: secret_agent_core::seal::Sealed,
    ck_wrap: secret_agent_core::seal::Boxed,
    meta: String,
    secret_box: secret_agent_core::seal::Boxed,
}

fn setup() -> World {
    // Phone: first run.
    let phone_enc = EncKeyPair::generate();
    let phone_sign = SignKeyPair::generate();
    let umk = UserMasterKey::generate();
    let ck = VaultKey::generate();
    let meta = canonical_json(&serde_json::json!({"name": "stripe.prod", "hosts": ["api.stripe.com"], "max_lease_secs": 900})).unwrap();
    let world = World {
        umk_wrap: umk.wrap_for_phone(&phone_enc.public()).unwrap(),
        ck_wrap: ck.wrap_for_owner(&umk, "personal"),
        secret_box: ck.seal_secret(&meta, b"sk_live_123"),
        meta,
        phone_enc,
        phone_sign,
        // Computer: enrolls with its own device key.
        device: EncKeyPair::generate(),
    };
    world
}

/// Phone side of an approval: open the hierarchy, reseal for the computer.
fn approve(w: &World, lease: Lease) -> Delivery {
    let umk = UserMasterKey::unwrap_with_phone(&w.phone_enc, &w.umk_wrap).unwrap();
    let ck = VaultKey::unwrap_as_owner(&umk, "personal", &w.ck_wrap).unwrap();
    let value = ck.open_secret(&w.meta, &w.secret_box).unwrap();
    Delivery::grant(&w.phone_sign, &w.device.public(), lease, &value).unwrap()
}

#[test]
fn approved_lease_works_until_it_expires() {
    let w = setup();
    let delivery = approve(&w, lease("atlas", 15, None));

    // The delivery survives the trip through the hub as JSON.
    let delivery: Delivery = serde_json::from_str(&serde_json::to_string(&delivery).unwrap()).unwrap();

    let mut active = delivery.open(&w.device, "atlas", &w.phone_sign.public(), NOW + 5).unwrap();
    assert_eq!(active.use_for(Mode::Http, "api.stripe.com", NOW + 10).unwrap(), b"sk_live_123");
    assert_eq!(active.use_for(Mode::Http, "api.stripe.com", NOW + 600).unwrap(), b"sk_live_123");
    assert_eq!(active.uses(), 2);

    // Not what was approved.
    assert_eq!(active.use_for(Mode::Run, "api.stripe.com", NOW + 601).unwrap_err(), Error::NotAllowed);
    assert_eq!(active.use_for(Mode::Http, "evil.example", NOW + 601).unwrap_err(), Error::NotAllowed);

    // Time is up: the value is gone, and stays gone.
    assert_eq!(active.use_for(Mode::Http, "api.stripe.com", NOW + 900).unwrap_err(), Error::Expired);
    assert!(!active.is_live(NOW + 10));
}

#[test]
fn once_means_once() {
    let w = setup();
    let mut active = approve(&w, lease("atlas", 15, Some(1))).open(&w.device, "atlas", &w.phone_sign.public(), NOW).unwrap();
    assert!(active.use_for(Mode::Http, "api.stripe.com", NOW + 1).is_ok());
    assert_eq!(active.use_for(Mode::Http, "api.stripe.com", NOW + 2).unwrap_err(), Error::NoUsesLeft);
}

#[test]
fn revocation_wipes_the_value() {
    let w = setup();
    let mut active = approve(&w, lease("atlas", 15, None)).open(&w.device, "atlas", &w.phone_sign.public(), NOW).unwrap();
    active.end();
    assert_eq!(active.use_for(Mode::Http, "api.stripe.com", NOW + 1).unwrap_err(), Error::Expired);
}

#[test]
fn a_hub_cannot_forge_widen_or_redirect() {
    let w = setup();
    let delivery = approve(&w, lease("atlas", 15, None));
    let approver = w.phone_sign.public();

    // Widen: stretch the expiry.
    let mut longer = delivery.clone();
    longer.lease.expires_at += 86_400;
    assert_eq!(longer.open(&w.device, "atlas", &approver, NOW).err(), Some(Error::Signature));

    // Redirect: another computer cannot open it, even with a matching id check.
    let other = EncKeyPair::generate();
    assert_eq!(delivery.open(&other, "atlas", &approver, NOW).err(), Some(Error::Open));
    assert_eq!(delivery.open(&w.device, "build-02", &approver, NOW).err(), Some(Error::WrongComputer));

    // Forge: the hub signs its own delivery (it knows the device's public key).
    let hub_key = SignKeyPair::generate();
    let forged = Delivery::grant(&hub_key, &w.device.public(), lease("atlas", 15, None), b"attacker-value").unwrap();
    assert_eq!(forged.open(&w.device, "atlas", &approver, NOW).err(), Some(Error::Signature));

    // Replay after expiry.
    assert_eq!(delivery.open(&w.device, "atlas", &approver, NOW + 901).err(), Some(Error::Expired));
}

#[test]
fn a_new_phone_enrolls_with_the_recovery_code() {
    let w = setup();
    let umk = UserMasterKey::unwrap_with_phone(&w.phone_enc, &w.umk_wrap).unwrap();
    let code = RecoveryCode::generate();
    let recovery_wrap = umk.wrap_for_recovery(&code);
    let written_down = code.to_text();

    // The old phone is gone. On the new phone:
    let new_phone = EncKeyPair::generate();
    let umk = UserMasterKey::unwrap_with_recovery(&RecoveryCode::parse(&written_down).unwrap(), &recovery_wrap).unwrap();
    let new_wrap = umk.wrap_for_phone(&new_phone.public()).unwrap();

    let umk = UserMasterKey::unwrap_with_phone(&new_phone, &new_wrap).unwrap();
    let ck = VaultKey::unwrap_as_owner(&umk, "personal", &w.ck_wrap).unwrap();
    assert_eq!(&**ck.open_secret(&w.meta, &w.secret_box).unwrap(), b"sk_live_123");
}

#[test]
fn a_typed_item_is_signed_and_a_plain_lease_keeps_its_bytes() {
    let w = setup();
    assert!(!canonical_json(&lease("atlas", 15, None)).unwrap().contains("item"));

    let mut typed = lease("atlas", 15, None);
    typed.mode = Mode::Ssh;
    typed.item = Some(serde_json::json!({"type": "ssh", "fields": {"host": "example.com"}}));
    let delivery = approve(&w, typed);
    assert!(delivery.open(&w.device, "atlas", &w.phone_sign.public(), NOW).is_ok());

    // A hub cannot point the key at another host, or drop the type.
    let mut moved = delivery.clone();
    moved.lease.item = Some(serde_json::json!({"type": "ssh", "fields": {"host": "evil.example"}}));
    assert_eq!(moved.open(&w.device, "atlas", &w.phone_sign.public(), NOW).err(), Some(Error::Signature));
    let mut untyped = delivery;
    untyped.lease.item = None;
    assert_eq!(untyped.open(&w.device, "atlas", &w.phone_sign.public(), NOW).err(), Some(Error::Signature));
}
