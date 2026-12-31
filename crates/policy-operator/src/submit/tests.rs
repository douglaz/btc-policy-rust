//! `spend plan`, `spend submit` and `freeze` with a scripted Bitcoin Core and guardians that listen on
//! this machine. The commands run in this process, so that a test can look for what they leave in it.

use super::*;
use base64::Engine;
use crate::backup::backup;
use crate::copies::copies;
use crate::delivery::tests::Held;
use crate::escape_wallet::escape_wallet;
use crate::recover::tests::{decode, login, run_all, serve, unsigned, Deposit, Fault, TIP, TO};
use crate::refresh::refresh;
use crate::retire::retire;
use crate::rev5::{assemble, seal};
use crate::rotate::rotate;
use crate::sign::test_sign;
use crate::spend::{freeze, spend};
use crate::status::{pending, status};
use crate::watch::watch;
use policy_btc::psbt::{Derivations, PsbtV0};
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_btc::descriptor::base58check_encode;
use policy_btc::signer::{Group, Stage};
use policy_crypto::rev5::{child_mac, random, verify};
use policy_fed::rev5::{canonical_der, validate_request, WALLET_POLICY};
use std::ffi::OsString;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, RwLock};

/// A process that a hook starts holds a copy of every open file of this one until its program begins, and so the
/// lock of every watch. The tests are threads of one process, so no other command runs beside one with a hook.
static HOOKS: RwLock<()> = RwLock::new(());

/// Only one test types it, because that test counts its copies.
const PIN: &str = "pin-5f1c-a77e";
const OTHER_PIN: &str = "nip-e77a-c1f5";

/// What one request was when a guardian had read it.
pub(crate) struct Seen {
    node: usize,
    pub(crate) body: Zeroizing<Vec<u8>>,
    /// The record and the saved pair at that time.
    journal: String,
    saved: String,
}

/// The reply of one guardian to one request. Nothing closes the connection.
pub(crate) type Answer = Box<dyn Fn(usize, &Request) -> Option<String> + Send>;
/// The body of one guardian's answer to a read of this path, with its status.
pub(crate) type Reads = Box<dyn Fn(usize, &str) -> Option<(u16, String)> + Send>;

pub(crate) struct Desk {
    pub(crate) folder: PathBuf,
    pub(crate) user: Key,
    /// The recovery keys of a vault with the option of `MAN-47`.
    pub(crate) cold: Vec<Key>,
    coordinator: Arc<Key>,
    pub(crate) live: Live,
    pub(crate) core: String,
    pub(crate) fault: Arc<Mutex<Fault>>,
    pub(crate) calls: Arc<Mutex<Vec<(String, Value)>>>,
    /// The channel keys of the guardians.
    pub(crate) channels: Vec<Key>,
    answer: Arc<Mutex<Answer>>,
    read: Arc<Mutex<Reads>>,
    pub(crate) seen: Arc<Mutex<Vec<Seen>>>,
    pub(crate) clock: Held,
    /// What happens each time a command says where it is.
    pub(crate) step: Mutex<Box<dyn Fn() + Send>>,
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// A stream that takes nothing once a text has come.
struct Closing<'a>(&'a mut Vec<u8>, &'a str);

impl Write for Closing<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(bytes);
        if !self.1.is_empty() && text.contains(self.1) {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        self.0.extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn accept(id: &str) -> Option<String> {
    let body = json!({"accepted": {"commitment_id": id, "first_seen": true}}).to_string();
    Some(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()))
}

/// One request, read without another copy of its PIN. A read is its path.
fn read_request(stream: &mut TcpStream) -> Option<Result<Zeroizing<Vec<u8>>, String>> {
    let mut raw = Zeroizing::new(vec![0; 1 << 16]);
    let mut end = 0;
    loop {
        let head = raw[..end].windows(4).position(|part| part == b"\r\n\r\n");
        let body = head.and_then(|head| {
            let text = std::str::from_utf8(&raw[..head]).unwrap();
            if text.starts_with("GET ") {
                return Some(0..0);
            }
            let size = text.lines().find_map(|line| line.strip_prefix("Content-Length: "));
            let size: usize = size.unwrap().parse().unwrap();
            (end == head + 4 + size).then_some(head + 4..end)
        });
        if let Some(body) = body {
            let line = std::str::from_utf8(&raw[..end]).unwrap_or_default().split(' ');
            let path = line.clone().nth(1).filter(|_| body.is_empty());
            return Some(path.map_or_else(|| Ok(Zeroizing::new(raw[body].to_vec())), |path| Err(path.into())));
        }
        match stream.read(&mut raw[end..]) {
            Ok(0) | Err(_) => return None,
            Ok(count) => end += count,
        }
    }
}

impl Desk {
    /// A vault of three guardians with a confirmed coin of each of these amounts.
    pub(crate) fn new(amounts: &[u64]) -> Self {
        let coins: Vec<_> = amounts.iter().map(|amount| (*amount, TIP - 20)).collect();
        Self::with(&coins, &|_| ())
    }

    /// The same with the height of each coin, for a ceremony that is changed first.
    pub(crate) fn with(coins: &[(u64, u64)], change: &dyn Fn(&mut Value)) -> Self {
        Self::build(coins, None, change)
    }

    /// With accounts, those of the user and of the recovery keys, the ceremony takes the option of `MAN-47`.
    pub(crate) fn build(coins: &[(u64, u64)], accounts: Option<[(String, Key); 4]>, change: &dyn Fn(&mut Value)) -> Self {
        let folder = std::env::temp_dir().join(format!("sub-{}", hex::encode(random::<8>().unwrap())));
        std::fs::create_dir(&folder).unwrap();
        let coordinator = Key::generate().unwrap();
        let mut members: Vec<_> = (0..3).map(|_| Key::guardian(Key::generate, child_mac).unwrap()).collect();
        members.sort_by_key(|(key, _)| key.public_key());
        let point = |key: &Key| hex::encode(key.public_key());
        let listeners: Vec<_> = (0..3).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let guardians = members.iter().zip(&listeners).map(|((key, _), listener)| {
            json!({"signing_pubkey": point(key), "channel_pubkey": point(&key.channel_key().unwrap()),
                "endpoints": [listener.local_addr().unwrap().to_string()], "chain_backend": "127.0.0.1:18443"})
        });
        let guardians: Vec<_> = guardians.collect();
        let mut spec: Value = serde_json::from_str(include_str!("../../tests/data/ceremony.json")).unwrap();
        spec["network"] = json!("regtest");
        spec["coordinator_auth_pubkey"] = json!(point(&coordinator));
        spec["guardians"] = json!(guardians);
        spec["read_auth"] = json!(false);
        spec["policy"]["max_derivation_index"] = json!(1);
        spec["policy"]["escape_feerate_floor"] = json!(1);
        spec.as_object_mut().unwrap().remove("escape_operator");
        let (user, cold) = match accounts {
            None => (Key::generate().unwrap(), vec![]),
            Some(accounts) => {
                let (texts, keys): (Vec<_>, Vec<_>) = accounts.into_iter().unzip();
                spec["wallet_policy"] = json!(true);
                spec["user_xpub"] = json!(texts[0]);
                spec["recovery_xpubs"] = json!(texts[1..]);
                spec.as_object_mut().unwrap().remove("recovery_pubkeys");
                for (entry, (_, parent)) in spec["guardians"].as_array_mut().unwrap().iter_mut().zip(&members) {
                    entry["parent_pubkey"] = json!(hex::encode(parent));
                }
                let mut keys = keys.into_iter();
                (keys.next().unwrap(), keys.collect())
            }
        };
        match cold.len() {
            0 => spec["user_pubkey"] = json!(point(&user)),
            _ => drop(spec.as_object_mut().unwrap().remove("user_pubkey")),
        }
        change(&mut spec);
        let (input, out) = (folder.join("input.json"), folder.join("vault"));
        std::fs::write(&input, spec.to_string()).unwrap();
        assemble(&input, &out, false, |_| Ok(())).unwrap();
        let manifest = std::fs::read_to_string(out.join("manifest.json")).unwrap();
        let manifest: Manifest = serde_json::from_str(&manifest).unwrap();
        for (node, (key, _)) in manifest.nodes.iter().zip(&members) {
            let digest = manifest.endorsement_digest(node).unwrap();
            let signature = hex::encode(key.sign(&digest).unwrap());
            std::fs::write(out.join(format!("endorsement-{}.txt", node.node_id)), signature).unwrap();
        }
        seal(&out, false).unwrap();
        let live = Live::read(&out.join("sealed")).unwrap();
        let secret = |name: &str, text: &str| crate::rev5::create_file(&folder.join(name), text).unwrap();
        secret("cookie", login());
        let digits = Zeroizing::new(hex::encode(coordinator.secret_bytes()));
        secret("key", &digits);

        let script = live.checked.vault.script.script_pubkey.clone();
        let deposits = coins.iter().zip(1u8..).map(|((amount, height), salt)| {
            let mut input = TxInput::from_display_txid_hex(&hex::encode([salt; 32]), 0, 0).unwrap();
            input.witness = vec![vec![salt; 40]];
            let output = TxOut {
                amount: *amount,
                script_pubkey: script.clone(),
            };
            Deposit {
                parent: BitcoinTx::new_v2(vec![input], vec![output], 0),
                vout: 0,
                height: *height,
            }
        });
        let none: Fault = Box::new(|_| None);
        let (deposits, fault) = (Arc::new(deposits.collect()), Arc::new(Mutex::new(none)));
        let calls = Arc::default();
        let core = serve(deposits, hex::encode(&script), Arc::clone(&calls), Arc::clone(&fault));
        let nobody: Answer = Box::new(|_, _| None);
        let (answer, seen) = (Arc::new(Mutex::new(nobody)), Arc::new(Mutex::new(Vec::new())));
        let silent: Reads = Box::new(|_, _| None);
        let desk = Self {
            folder,
            user,
            cold,
            coordinator: Arc::new(coordinator),
            live,
            core,
            fault,
            calls,
            channels: members.iter().map(|(key, _)| key.channel_key().unwrap()).collect(),
            answer,
            read: Arc::new(Mutex::new(silent)),
            seen,
            clock: Held::new(),
            step: Mutex::new(Box::new(|| ())),
        };
        for (node, listener) in listeners.into_iter().enumerate() {
            desk.guard(node, listener);
        }
        desk
    }

    fn guard(&self, node: usize, listener: TcpListener) {
        let (answer, seen) = (Arc::clone(&self.answer), Arc::clone(&self.seen));
        let read_answer = Arc::clone(&self.read);
        let (journal, saved) = (self.folder.join("journal"), self.folder.join("saved"));
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let Some(body) = read_request(&mut stream) else {
                    continue;
                };
                let body = match body {
                    Ok(body) => body,
                    Err(path) => {
                        let given = (*read_answer.lock().unwrap())(node, &path);
                        let given = given.map(|(status, body)| {
                            format!("HTTP/1.1 {status} CHOSEN\r\nContent-Length: {}\r\n\r\n{body}", body.len())
                        });
                        let _ = stream.write_all(given.unwrap_or_default().as_bytes());
                        continue;
                    }
                };
                let request = Request::parse(&body).unwrap();
                let read = |path| std::fs::read_to_string(path).unwrap_or_default();
                let given = (*answer.lock().unwrap())(node, &request);
                seen.lock().unwrap().push(Seen {
                    node,
                    body,
                    journal: read(&journal),
                    saved: read(&saved),
                });
                let _ = stream.write_all(given.unwrap_or_default().as_bytes());
            }
        });
    }

    pub(crate) fn path(&self, name: &str) -> String {
        self.folder.join(name).to_str().unwrap().into()
    }

    /// Every guardian answers in this way from now on.
    pub(crate) fn guardians(&self, answer: impl Fn(usize, &Request) -> Option<String> + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(answer);
        self.seen.lock().unwrap().clear();
    }

    /// Every guardian answers a read in this way from now on.
    pub(crate) fn reads(&self, read: impl Fn(usize, &str) -> Option<(u16, String)> + Send + 'static) {
        *self.read.lock().unwrap() = Box::new(read);
    }

    /// The commitment that a guardian computes for a request.
    pub(crate) fn id(live: &Live, request: &Request) -> String {
        let vault = &live.checked.vault.script;
        let mut primary = Spend::decode(request.primary(), vault).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(request.primary()).unwrap();
        let psbt = PsbtV0::deserialize(&raw).unwrap();
        let coins: u64 = psbt.inputs.iter().map(|input| input.witness_utxo.as_ref().unwrap().amount).sum();
        primary.fee = coins - primary.tx.outputs.iter().map(|output| output.amount).sum::<u64>();
        hex::encode(primary.commitment(&live.checked.wallet, request.expiry(), request.policy_version()))
    }

    /// Bitcoin Core answers `gettxout` with these in turn from now on, and then with the last.
    pub(crate) fn coins(&self, answers: Vec<Value>) {
        let mut answers = answers.into_iter().peekable();
        *self.fault.lock().unwrap() = Box::new(move |method| {
            if method != "gettxout" {
                return None;
            }
            let next = answers.next()?;
            if answers.peek().is_none() {
                answers = vec![next.clone()].into_iter().peekable();
            }
            Some(json!({"result": next}))
        });
    }

    pub(crate) fn asked(&self, method: &str) -> usize {
        self.calls.lock().unwrap().iter().filter(|(name, _)| name == method).count()
    }

    pub(crate) fn run(&self, args: &[&str], typed: &str, closes: (&str, &str)) -> (u8, String, String) {
        let hook = args.contains(&"--on-alert");
        let _alone = hook.then(|| HOOKS.write().unwrap_or_else(|held| held.into_inner()));
        let _beside = (!hook).then(|| HOOKS.read().unwrap_or_else(|held| held.into_inner()));
        self.calls.lock().unwrap().clear();
        let (cookie, sealed) = (self.path("cookie"), self.live.folder.to_str().unwrap().to_owned());
        let shared = ["--sealed", &sealed, "--core", &self.core, "--core-auth", &cookie];
        let (words, shared) = match args[0] {
            "freeze" => (1, &shared[..]),
            "backup" => (2, if args[1] == "verify" { &[][..] } else { &shared[..2] }),
            "test-sign" | "status" | "pending" | "watch" => (1, &shared[..2]),
            "retire" => (2, &shared[..2]),
            "escape-wallet" => (1, &[][..]),
            _ => (2, &shared[..]),
        };
        let own = args[words..].iter().chain(shared);
        let given: Vec<OsString> = args[1..words].iter().chain(own).map(OsString::from).collect();
        let (input, mut keys) = std::io::pipe().unwrap();
        keys.write_all(typed.as_bytes()).unwrap();
        drop(keys);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Io {
            input: input.as_fd(),
            out: &mut Closing(&mut out, closes.0),
            err: &mut Closing(&mut err, closes.1),
            at: &|_| (*self.step.lock().unwrap())(),
            clock: &self.clock,
        };
        let status = match args[0] {
            "freeze" => freeze(&given, &mut io),
            "backup" => backup(&given, &mut io),
            "refresh" => refresh(&given, &mut io),
            "retire" => retire(&given, &mut io),
            "escape-wallet" => escape_wallet(&given, &mut io),
            "rotate" => rotate(&given, &mut io),
            "test-sign" => test_sign(&given, &mut io),
            "status" => status(&given, &mut io),
            "pending" => pending(&given, &mut io),
            "watch" => watch(&given, &mut io),
            _ => spend(&given, &mut io),
        };
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (status, text(out), text(err))
    }

    pub(crate) fn plan(&self, amount: &str, out: &str) -> (u8, String, String) {
        let out = self.path(out);
        let args = ["spend", "plan", "--destination", &self.hot(), "--amount", amount, "--out", &out];
        self.run(&args, "", ("", ""))
    }

    fn hot(&self) -> String {
        let script = self.live.checked.hot.first().unwrap();
        policy_btc::address::address_of(script, "regtest").unwrap()
    }

    /// The user's signer. It leaves the previous transactions where they are.
    pub(crate) fn sign(&self, file: &str) -> BitcoinTx {
        let mut psbt = decode(&self.path(file));
        let tx = unsigned(&psbt);
        let script = &self.live.checked.vault.script.witness_script;
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            let amount = input.witness_utxo.as_ref().unwrap().amount;
            let digest = tx.bip143_sighash(index as u32, script, amount, 1).unwrap();
            let mut signature = self.user.sign(&digest).unwrap();
            signature.push(1);
            input.partial_sigs.insert(self.user.public_key(), signature);
        }
        std::fs::write(self.path(file), psbt.to_base64()).unwrap();
        tx
    }

    fn signed_plan(&self) -> (BitcoinTx, BitcoinTx, String) {
        let (status, shown, errors) = self.plan("300000", "plan");
        assert_eq!(status, 0, "{errors}");
        (self.sign("plan/hot.psbt"), self.sign("plan/escape.psbt"), shown)
    }

    /// Submit the planned pair with these arguments for a request that lives and is watched for so long.
    fn submit(&self, times: [&str; 2], more: &[&str], typed: &str, closes: (&str, &str)) -> (u8, String, String) {
        let [key, hot, escape, journal] =
            ["key", "plan/hot.psbt", "plan/escape.psbt", "journal"].map(|name| self.path(name));
        let mut args = vec!["spend", "submit", "--hot", &hot, "--escape", &escape, "--valid-secs", times[0]];
        args.extend(["--watch-grace-secs", times[1]]);
        for (name, value) in [("--key", &key), ("--journal", &journal)] {
            if !more.contains(&name) {
                args.extend([name, value]);
            }
        }
        args.extend(more);
        self.run(&args, typed, closes)
    }

    fn freeze(&self, typed: &str) -> (u8, String, String) {
        let [key, saved, journal] = ["key", "saved", "journal"].map(|name| self.path(name));
        let args = ["freeze", "--key", &key, "--request", &saved, "--journal", &journal];
        self.run(&[&args[..], &["--watch-grace-secs", "4000"]].concat(), typed, ("", ""))
    }
}

pub(crate) fn coin(output: &TxOut) -> Value {
    json!({"value": output.amount as f64 / 1e8, "scriptPubKey": {"hex": hex::encode(&output.script_pubkey)}})
}

fn typed(pin: &str) -> String {
    // In one allocation, because a test counts the copies of a PIN.
    ["SPEND\n", pin, "\n"].concat()
}

/// A device's account on a test network with this fingerprint, and the vault's key below it.
pub(crate) fn account(fingerprint: &str) -> (String, Key) {
    let (parent, chain) = (Key::generate().unwrap(), random::<32>().unwrap());
    let head = [4, 53, 135, 207, 1, 7, 7, 7, 7, 128, 0, 0, 0];
    let text = base58check_encode(&[&head[..], &chain, &parent.public_key()].concat());
    let (middle, chain) = parent.child(&chain, child_mac).unwrap().unwrap();
    let (key, _) = middle.child(&chain, child_mac).unwrap().unwrap();
    (format!("[{fingerprint}/0']{text}"), key)
}

/// `OPR-94`: every plan names the keys of its signers and nothing else, whatever comes back in those fields
/// is accepted, and none of it reaches a guardian. A global extended key is refused (`OPR-24`).
#[test]
fn a_device_finds_its_key_in_every_plan_and_no_guardian_sees_the_field() {
    let prints = ["a1a1a1a1", "b2b2b2b2", "c3c3c3c3", "d4d4d4d4"];
    let desk = Desk::build(&[(400_000, 200), (700_000, 200)], Some(prints.map(account)), &|spec| {
        spec["recovery_timelock"] = json!(0x0040_0004);
        spec["policy"]["refresh_min_interval_secs"] = json!(5_000);
        spec["policy"]["hot_window_secs"] = json!(172_800);
    });
    let field = |print: &str, key: &Key| {
        (key.public_key().to_vec(), hex::decode(format!("{print}000000800000000000000000")).unwrap())
    };
    let user = [field(prints[0], &desk.user)].into();
    let cold = prints[1..].iter().zip(&desk.cold).map(|(print, key)| field(print, key)).collect();
    let script = &desk.live.checked.vault.script.witness_script;
    let read = |file: &str, signers: &Derivations, outputs: &[bool]| {
        let psbt = decode(&desk.path(file));
        assert!(psbt.inputs.len() == 2 && psbt.inputs.iter().all(|input| input.derivations == *signers));
        assert!(psbt.inputs.iter().all(|input| input.witness_script.as_ref() == Some(script)));
        let own: Vec<_> = outputs.iter().map(|own| if *own { signers.clone() } else { Derivations::new() }).collect();
        assert_eq!(psbt.outputs, own);
        psbt
    };
    let (status, shown, errors) = desk.plan("900000", "plan");
    assert_eq!(status, 0, "{errors}");
    read("plan/hot.psbt", &user, &[false, true]);
    read("plan/escape.psbt", &user, &[false]);
    let fresh = desk.path("fresh");
    let (status, batch, errors) = desk.run(&["refresh", "plan", "--out", &fresh], "", ("", ""));
    assert_eq!(status, 0, "{errors}");
    read("fresh/batch-1/refresh.psbt", &user, &[true]);
    // The validator before the device shows what the plan showed, and only for this vault.
    let validate = |request: &str| validate_request(&desk.live.folder, Path::new(&desk.path(request)));
    assert!(shown.starts_with(&validate("plan/request.json").unwrap()));
    assert!(batch.contains(&validate("fresh/batch-1/request.json").unwrap()));
    let request = std::fs::read_to_string(desk.path("plan/request.json")).unwrap();
    for (from, to, reason) in [
        (&desk.live.manifest.wallet_id[..], "another", "request of another vault"),
        ("\"escape\"", "\"refresh\"", "unknown field"),
    ] {
        std::fs::write(desk.path("wrong"), request.replace(from, to)).unwrap();
        let refused = validate("wrong").unwrap_err();
        assert!(refused.contains(reason), "{refused}");
    }

    let (sealed, cookie) = (desk.live.folder.to_str().unwrap(), desk.path("cookie"));
    let (backup, policy) = (format!("{sealed}/descriptor-backup.json"), format!("{sealed}/{WALLET_POLICY}"));
    let recover = |source: &[&str], out: &str| {
        let out = desk.path(out);
        run_all(&[&["plan"], source, &["--core", &desk.core, "--core-auth", &cookie, "--to", TO, "--out", &out]].concat())
    };
    assert_eq!(recover(&["--sealed", sealed], "cold").0, 0);
    read("cold", &cold, &[false]);
    assert_eq!(recover(&["--backup", &backup, "--wallet-policy", &policy], "same").0, 0);
    let bytes = |file: &str| std::fs::read(desk.path(file)).unwrap();
    assert_eq!(bytes("cold"), bytes("same"));
    assert_eq!(recover(&["--sealed", sealed, "--wallet-policy", &policy], "none").0, 2);

    // From here on the file is damaged. Only what needs it stops.
    let damaged = std::fs::read_to_string(&policy).unwrap() + "\n";
    std::fs::write(&policy, damaged).unwrap();
    for source in [&["--sealed", sealed][..], &["--backup", &backup, "--wallet-policy", &policy]] {
        let (status, _, errors) = recover(source, "none");
        assert!(status == 1 && errors.contains(WALLET_POLICY), "{errors}");
    }
    let (status, _, errors) = desk.plan("900000", "none");
    assert!(status == 1 && errors.contains("wallet-policy.json: its bytes"), "{errors}");
    assert_eq!(recover(&["--backup", &backup], "bare").0, 0);
    let bare = read("bare", &Derivations::new(), &[false]);
    assert_eq!(bare.unsigned_tx_bytes, decode(&desk.path("cold")).unsigned_tx_bytes);

    // One holder after the other: the file keeps the fields and the first signature.
    let vault = &desk.live.checked.vault;
    let mut signed = decode(&desk.path("cold"));
    for key in &desk.cold[1..] {
        policy_btc::signer::sign(std::slice::from_mut(&mut signed), &vault.script, key).unwrap();
        signed = PsbtV0::read_artifact(signed.to_base64().as_bytes()).unwrap();
    }
    assert!(signed.inputs.iter().all(|input| input.derivations == cold && input.partial_sigs.len() == 2));
    vault.finalize_recovery(signed.to_base64().as_bytes()).unwrap();

    let hot = desk.sign("plan/hot.psbt");
    desk.sign("plan/escape.psbt");
    let named = |file: &str| decode(&desk.path(file));
    let write = |file: &str, bytes: Vec<u8>| std::fs::write(desk.path(file), bytes).unwrap();
    let bare = ["plan/hot.psbt", "plan/escape.psbt"].map(|file| {
        let mut psbt = named(file);
        psbt.inputs.iter_mut().for_each(|input| input.derivations.clear());
        psbt.outputs.iter_mut().for_each(|fields| fields.clear());
        psbt.to_base64()
    });
    let group = Group::spend(bare[0].as_bytes(), bare[1].as_bytes(), &desk.live.policy(), Stage::Signed).unwrap();
    let expected: Vec<_> = group.0.iter().map(|member| member.wire(&vault.script).to_base64()).collect();
    // Another fingerprint in one member, and no field left in the other.
    let mut altered = named("plan/hot.psbt");
    altered.inputs[0].derivations.values_mut().for_each(|value| value[0] ^= 1);
    altered.outputs[0].extend(user.clone());

    // A global extended key, or a malformed field, is refused before anything is sent. A 65-byte key is malformed.
    let mut global = altered.serialize();
    global.splice(5..5, [&[79, 1][..], &[2; 78], &[4, 0, 0, 0, 0]].concat());
    let long = hex::decode(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
         483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    );
    let long = Derivations::from([(long.unwrap(), vec![0; 4])]);
    let [mut cut, mut coin_side, mut change_side] = [(); 3].map(|()| altered.clone());
    cut.inputs[1].derivations.values_mut().for_each(|value| value.truncate(3));
    coin_side.inputs[1].derivations.extend(long.clone());
    change_side.outputs[1].extend(long);
    for (file, reason) in [
        (global.clone(), "global extended public key"),
        (cut.serialize(), "invalid PSBT input field"),
        (coin_side.serialize(), "invalid PSBT input field"),
        (change_side.serialize(), "invalid public derivation"),
    ] {
        write("plan/hot.psbt", file);
        let (status, _, errors) = desk.submit(["600", "4000"], &[], &typed(OTHER_PIN), ("", ""));
        assert!(status == 1 && errors.contains(reason), "{errors}");
        assert!(desk.seen.lock().unwrap().is_empty());
    }
    let hot_file = desk.path("plan/hot.psbt");
    write("plan/hot.psbt", global.clone());
    let (_, _, errors) = desk.run(&["test-sign", "--key", "none", "--psbt", &hot_file], "", ("", ""));
    assert!(errors.contains("global extended public key"), "{errors}");
    assert!(vault.finalize_recovery(&global).unwrap_err().contains("global extended public key"));
    PsbtV0::deserialize(&global).unwrap_err();

    write("plan/hot.psbt", altered.to_base64().into());
    write("plan/escape.psbt", bare[1].clone().into());
    let live = Live::read(&desk.live.folder).unwrap();
    desk.guardians(move |_, request| accept(&Desk::id(&live, request)));
    desk.coins(vec![coin(&hot.outputs[1])]);
    let (status, _, errors) = desk.submit(["600", "4000"], &[], &typed(OTHER_PIN), ("", ""));
    assert_eq!(status, 0, "{errors}");
    let seen = desk.seen.lock().unwrap();
    let sent = Request::parse(&seen[0].body).unwrap();
    assert_eq!([sent.primary(), sent.escape().unwrap()], [&expected[0], &expected[1]]);
}

#[test]
fn a_pair_is_sent_as_it_was_shown_and_only_the_chain_ends_the_watch() {
    let desk = Desk::new(&[400_000, 700_000]);
    let (hot, escape, shown) = desk.signed_plan();
    let display = shown.split("what this display").next().unwrap().to_owned();
    assert!(display.contains(&format!("output 0: 300000 sat to {}", desk.hot())), "{display}");
    assert!(shown.contains("- The payment carries one Escape at one signed fee"));
    let request: Value =
        serde_json::from_str(&std::fs::read_to_string(desk.path("plan/request.json")).unwrap()).unwrap();
    assert_eq!(request["spend"]["wallet_id"], desk.live.manifest.wallet_id);

    // Another amount, another script, no answer and no output are not the payment.
    let change = &hot.outputs[1];
    let mut wrong = change.clone();
    wrong.amount += 1;
    let pins = Arc::new(Mutex::new(Vec::new()));
    desk.coins(vec![Value::Null, coin(&wrong), coin(&hot.outputs[0]), json!("CHOSEN"), coin(change)]);
    let live = Live::read(&desk.live.folder).unwrap();
    let (credential, held) = (Arc::clone(&desk.coordinator), Arc::new(Mutex::new(Vec::new())));
    let counts = Arc::clone(&held);
    desk.guardians(move |node, request| {
        match node {
            1 => {
                // Before the first answer to the first byte.
                counts.lock().unwrap().push(copies(credential.secret_bytes()).len());
                Some("HTTP/1.1 400 CHOSEN\r\nContent-Length: 6\r\n\r\nCHOSEN".into())
            }
            2 => None,
            _ => accept(&Desk::id(&live, request)),
        }
    });
    {
        let (pins, mut fault) = (Arc::clone(&pins), desk.fault.lock().unwrap());
        let mut before = std::mem::replace(&mut *fault, Box::new(|_| None));
        *fault = Box::new(move |method| {
            if pins.lock().unwrap().is_empty() {
                pins.lock().unwrap().push(copies(PIN.as_bytes()).len());
            }
            before(method)
        });
    }
    let before = desk.clock.wall();
    let saved = desk.path("saved");
    let own = ["--node", "1", "--save", &saved];
    let (status, out, err) = desk.submit(["600", "4000"], &own, &typed(PIN), ("", ""));
    assert_eq!(status, 0, "{err}");
    let end = "It was broadcast, which is no confirmation\n";
    assert!(out.starts_with(&display) && out.ends_with(end), "{out}");
    assert!(err.starts_with("Type SPEND to authorize:PIN: delivery may already have happened;"), "{err}");
    assert_eq!(err.matches(WARNING).count(), 2, "{err}");
    assert_eq!(desk.asked("gettxout"), 5);
    // The test has the credential once.
    assert_eq!(*held.lock().unwrap(), [1], "the credential outlived the request's signature");
    // What was typed and the three requests that arrived are the test's own.
    assert_eq!(*pins.lock().unwrap(), [4], "the PIN outlived its request");

    let journal = std::fs::read_to_string(desk.path("journal")).unwrap();
    let kept = std::fs::read_to_string(&saved).unwrap();
    {
        let seen = desk.seen.lock().unwrap();
        assert_eq!(seen.iter().map(|seen| seen.node).collect::<Vec<_>>(), [1, 2, 0]);
        for one in seen.iter() {
            assert_eq!(*one.body, *seen[0].body, "each endpoint gets the same bytes");
            // Both files were whole when the first byte left.
            assert_eq!((&one.journal, &one.saved), (&journal, &kept));
        }
        let sent = Request::parse(&seen[0].body).unwrap();
        assert_eq!(sent.expiry(), before + 600);
        let digest = sent.digest(&desk.live.checked.wallet);
        let signature = canonical_der(sent.signature()).unwrap();
        assert!(verify(&desk.coordinator.public_key(), &digest, &signature));
        let policy = desk.live.policy();
        let (one, other) = (sent.primary(), sent.escape().unwrap());
        let group = Group::spend(one.as_bytes(), other.as_bytes(), &policy, policy_btc::signer::Stage::Signed);
        let group = group.unwrap();
        let vault = &desk.live.checked.vault.script;
        assert_eq!(group.display(&desk.live.checked.wallet, vault, "regtest"), display);
        let parents = group.0.iter().flat_map(|member| &member.psbt.inputs);
        assert!(parents.into_iter().all(|input| input.non_witness_utxo.is_none()));

        let line: Value = serde_json::from_str(&journal).unwrap();
        assert_eq!(line["commitment_id"], Desk::id(&desk.live, &sent));
        assert_eq!(line["txids"], json!([hot.txid_display_hex(), escape.txid_display_hex()]));
        assert_eq!(line["display"], display);
        let points = line["outpoints_v1"].as_array().unwrap();
        assert_eq!(points.len(), hot.inputs.len());
        assert!(points[0].as_str().unwrap().starts_with(&hex::encode(hot.inputs[0].prev_txid_le)));
        let saved: Value = serde_json::from_str(&kept).unwrap();
        assert_eq!((&saved["expiry"], &saved["spend"]["spend"]), (&json!(sent.expiry()), &json!(one)));
    }
    for text in [&out, &err, &journal, &kept, &shown] {
        assert!(!text.contains(PIN) && !text.contains("CHOSEN"), "{text}");
    }

    // `freeze` sends the same pair and expiry in another request, and is the same for each PIN.
    desk.coins(vec![coin(change)]);
    let ends: Vec<_> = [PIN, OTHER_PIN].iter().map(|pin| desk.freeze(&typed(pin))).collect();
    assert_eq!(ends[0].0, 0, "{}", ends[0].2);
    let same = |text: &str| -> String {
        let lines = text.lines().filter(|line| !line.starts_with("commitment id "));
        lines.collect::<Vec<_>>().join("\n")
    };
    assert_eq!((ends[0].0, &ends[0].1, same(&ends[0].2)), (ends[1].0, &ends[1].1, same(&ends[1].2)));
    let seen = desk.seen.lock().unwrap();
    let sent: Vec<_> = seen.iter().map(|seen| Request::parse(&seen.body).unwrap()).collect();
    let (first, last) = (&sent[0], sent.last().unwrap());
    assert_eq!((first.primary(), first.expiry()), (last.primary(), last.expiry()));
    assert!(first.nonce() != last.nonce() && last.pin() == OTHER_PIN);
}

#[test]
fn what_ends_a_command_before_the_offer_sends_nothing() {
    let desk = Desk::new(&[1_000_000]);
    desk.signed_plan();
    let (saved, stranger) = (desk.path("saved"), desk.path("stranger"));
    let (shared, open) = (desk.path("plan/../saved"), desk.path("open"));
    std::fs::write(&open, "").unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
    let other = Zeroizing::new(hex::encode(Key::generate().unwrap().secret_bytes()));
    crate::rev5::create_file(&desk.folder.join("stranger"), &other).unwrap();
    let words = typed("1234");
    let save = ["--save", &saved[..]];
    let times = ["600", "4000"];
    let mut line = String::new();
    for (more, typed, closes, says) in [
        (&[][..], "SPEND", ("", ""), "not confirmed"),
        (&[], "yes\n", ("", ""), "not confirmed"),
        (&[], "SPEND\n\n", ("", ""), "the PIN is empty"),
        (&["--key", &stranger], &words[..], ("", ""), "not the coordinator key of this vault"),
        (&["--key", &saved], &words, ("", ""), "refused:"),
        // These come before anything is asked for.
        (&["--journal", "/dev/null"], "", ("", ""), "Nothing was sent"),
        (&["--journal", &open], "", ("", ""), "only its owner can read. Nothing was sent"),
        (&["--journal", &saved], "", ("", ""), "--save and --journal name the same file"),
        (&["--journal", &shared], "", ("", ""), "--save and --journal name the same file"),
        (&["--node", "3"], &words, ("", ""), "no index"),
        (&[], &words, ("authorization (caller hint", ""), "refused:"),
        (&[], &words, ("", "Type SPEND"), "refused:"),
        (&[], &words, ("", "PIN: "), "refused:"),
        (&[], &words, ("", "delivery may already have happened"), "refused:"),
    ] {
        let (status, _, err) = desk.submit(times, &[more, &save[..]].concat(), typed, closes);
        assert_eq!(status, 1, "{says}: {err}");
        assert!(err.contains(says), "{says}: {err}");
        assert!(!Path::new(&saved).exists(), "{says}: the unfinished file is left");
        line = err;
    }
    assert!(!line.contains("DEFINITE NO DELIVERY"));
    for times in [["0", "4000"], ["600", "0"], ["18446744073709551615", "1"], ["9223372036854775807", "1"]] {
        assert_eq!(desk.submit(times, &[], &words, ("", "")).0, 1, "{times:?}");
    }
    assert_eq!(desk.submit(["-1", "4000"], &[], &words, ("", "")).0, 2);
    let (_, _, err) = desk.submit(["600", "3659"], &[], "\n", ("", ""));
    assert!(err.starts_with("WARNING: --watch-grace-secs 3659 is below 3660"), "{err}");

    // A pair whose members are not what the user signed together goes no further than its check.
    desk.plan("200000", "second");
    desk.sign("second/hot.psbt");
    let second = desk.path("second/hot.psbt");
    let first = std::fs::read(desk.path("plan/escape.psbt")).unwrap();
    for (name, bytes) in [("plan/escape.psbt", std::fs::read(&second).unwrap()), ("plan/hot.psbt", first)] {
        let kept = std::fs::read(desk.path(name)).unwrap();
        std::fs::write(desk.path(name), bytes).unwrap();
        let (status, out, err) = desk.submit(times, &save, &words, ("", ""));
        assert_eq!((status, out.as_str()), (1, ""), "{err}");
        std::fs::write(desk.path(name), kept).unwrap();
    }
    assert!(desk.seen.lock().unwrap().is_empty());
    assert_eq!(desk.asked("gettxout"), 0);
}

#[test]
fn only_a_request_that_never_left_may_be_sent_again() {
    let desk = Desk::new(&[1_000_000]);
    let (hot, ..) = desk.signed_plan();
    let (saved, words) = (desk.path("saved"), typed("1234"));
    // Every answer is lost, and the payment never appears.
    desk.coins(vec![Value::Null]);
    let (status, out, err) = desk.submit(["60", "60"], &["--save", &saved], &words, ("", ""));
    assert_eq!(status, 1);
    assert_eq!(desk.seen.lock().unwrap().len(), 3);
    assert!(err.contains("inconclusive: ") && err.matches(WARNING).count() == 3, "{err}");
    assert!(!out.contains("observed") && !err.contains(NO_DELIVERY));
    assert!(Path::new(&saved).exists());
    // The next `freeze` could not read a pair that has a line of the record after it.
    std::fs::rename(desk.path("journal"), desk.path("kept")).unwrap();
    std::fs::hard_link(&saved, desk.path("journal")).unwrap();
    let (status, _, err) = desk.freeze("");
    assert!(status == 1 && err.contains("--request and --journal name the same file"), "{err}");
    std::fs::rename(desk.path("kept"), desk.path("journal")).unwrap();
    // The request has expired since, and a saved pair without its end is unfinished.
    let (status, _, err) = desk.freeze(&words);
    assert!(status == 1 && err.contains("has expired"), "{err}");
    // It is no reason to pay again (`OPR-51`).
    let check = err.find("checked the chain in another way").expect("the check comes first");
    assert!(err.find("a fresh pair").is_some_and(|fresh| check < fresh), "{err}");
    let whole = std::fs::read_to_string(&saved).unwrap();
    std::fs::write(&saved, whole.split("  \"expiry\"").next().unwrap()).unwrap();
    let (status, _, err) = desk.freeze(&words);
    assert!(status == 1 && err.contains("not a finished file"), "{err}");
    std::fs::write(&saved, whole.replace(&desk.live.manifest.wallet_id, &"00".repeat(32))).unwrap();
    assert!(desk.freeze(&words).2.contains("another vault"));
    std::fs::remove_file(&saved).unwrap();

    // A report that is lost after the offer ends no watch, and the exit status shows it.
    desk.coins(vec![Value::Null, coin(&hot.outputs[1])]);
    let (status, out, _) = desk.submit(["60", "60"], &[], &words, ("", "node 0, 1, 2: "));
    assert!(status == 1 && out.contains("observed: "), "{out}");
    assert_eq!(desk.asked("gettxout"), 2);
}

#[test]
fn a_plan_is_refused_before_the_chain_or_leaves_no_file() {
    let desk = Desk::new(&[1_000_000]);
    let (hot, out) = (desk.hot(), desk.path("out"));
    let plan = |to: &str, amount: &str, more: &[&str], closes: &str| {
        let args = ["spend", "plan", "--destination", to, "--amount", amount, "--out", &out];
        let (status, _, err) = desk.run(&[&args[..], more].concat(), "", (closes, ""));
        assert!(!Path::new(&out).exists(), "{err}");
        (status, desk.calls.lock().unwrap().len(), err)
    };
    for (to, amount, more, status) in [
        (TO, "1000", &[][..], 1),
        (&hot, "0", &[], 1),
        (&hot, "50000001", &[], 1),
        (&hot, "1e3", &[], 2),
        (&hot, "1000", &["--amount", "1000"], 2),
        (&hot, "1000", &["--fee", "1"], 2),
        (&hot, "1000", &["--fee"], 2),
    ] {
        let (given, calls, err) = plan(to, amount, more, "");
        assert_eq!((given, calls), (status, 0), "{to} {amount} {more:?}: {err}");
    }
    let (status, calls, _) = plan(&hot, "300000", &[], "what this display");
    assert!(status == 1 && calls > 0, "a lost preview writes nothing");
    let (status, _, err) = plan(&hot, "2000000", &[], "");
    assert!(status == 1 && err.contains("cannot be funded"), "{err}");
    let args: Vec<OsString> = ["submit", "--help"].map(OsString::from).into();
    let (stdin, mut help, mut err) = (std::io::stdin(), Vec::new(), Vec::new());
    let mut io = Io {
        input: stdin.as_fd(),
        out: &mut help,
        err: &mut err,
        at: &|_| (),
        clock: &desk.clock,
    };
    assert_eq!(spend(&args, &mut io), 0);
    assert!(String::from_utf8(help).unwrap().contains(" 19. While a payment over pending change"));
}
