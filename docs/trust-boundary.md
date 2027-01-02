# Trust boundary

Lean 4 checks properties of the policy transitions. The [formal core](formal-core.md)
lists the theorems.

- **Codec.** Dust thresholds, transaction parsing and BIP-143 preimages.
- **Guardian.** The `revision5_*` theorems cover what one guardian's
  state does with the inputs that Rust passes in:
  - *Hot window.* Over any run of steps the booked charges stay within the window
    limit. An accepted Hot spend books its whole charge. Such an acceptance drops the
    charges whose monotonic window and wall expiry are both past. Any step can refund a
    charge before that, but only one that this guardian never exposed, whose expiry the
    clock has passed and whose spend has left the registry.
    The amount of the charge and both clock readings come from Rust.
  - *Signing.* A release answer proves a due row of that commitment. When Rust reports
    a resident transaction, it also proves that a Refresh replaces a Refresh of the same
    ordered coins with a higher fee. It refuses no other commitment, and no state
    releases both a Hot spend or a Refresh and an Escape. That one coin confirms once
    is Bitcoin's rule and no theorem here.
  - *Silence.* A clock advance before the cutoff gives the same answer armed or
    unarmed, and so do the admission and the release of a Refresh. The answers to
    whole request sequences with Spends under both PINs are tested, not proved.
  - *Lockdown and Escape.* Lockdown is final, an armed guardian releases no Hot spend,
    an Escape needs Lockdown, is released only inside its window and stays due until that
    closes, the row of a selected Escape lives that long, every row leaves by its own
    times, and an armed cutoff never moves later at a holder decision, except to the present
    time when it has passed. Lockdown ends no decision that is still due, and a window that
    has closed stays closed. Lockdown can come before the window opens, when the clock ran
    ahead and was corrected.
    How the cutoff is computed is tested, not proved.
  - *Admission.* Which outcomes are relayed, stored and repeated, which refusals name
    the pair of an accepted Spend, and that a request with the Duress PIN marks that pair in
    its first step, for every later holder decision. That Rust takes this step before it asks
    the backend is tested, not proved.
  - *Retained history.* Over any run of steps the charges stay within the fixed ceilings.
    The size of each request comes from Rust.

  No theorem covers reorganizations, that an unused charge is refunded in the end, the
  threshold of the federation, or two guardians together.

The native runtime supplies the evidence those transitions consume. Trust in
end-to-end operation includes the following components.

- The Lean compiler and runtime, C11 wire bridge, and Rust FFI owner thread. The audit
  does not check which Lean declaration holds each C name that the bridge calls. The
  runtime is linked into the programs from the static archives of the pinned toolchain,
  without Lean's own kernel and compiler. It starts only the modules that the policy core
  imports. The runtime also brings mimalloc and the CaDiCaL solver, which no policy code
  calls. The programs load GMP, which Lean uses for large numbers, libuv and the C++
  library as shared libraries, and no OpenSSL.
- Rust PSBT and manifest parsing, transaction assembly, guardian scheduling,
  key and PIN custody, TLS and authorization.
- The kernel's memory lock. See [below](#memory-that-is-locked).
- Bitcoin Core for chain, prevout, and mempool observations and for transaction
  validation. The Rust runtime uses these observations when asking Lean to
  authorize release.
- The operating system, random number generator, file permissions, and guardian
  operator. Each guardian has one start and holds its keys, configuration and
  Lockdown latch for the life of its process. The deployment requires volatile
  storage and a reboot leaves the guardian unable to rejoin.

## Memory that is locked

The signing key, the channel key and the two PIN slots are each written straight into a page of their
own, which was locked against paging and left out of a dump before. A guardian that cannot lock a
page for a key ends before showing a pairing code. PIN-slot allocation is
checked during preparation. Setup also uses locked pages for the host input,
coordinator PIN entry and the serialized preparation request. Allow these
pages under the memory-lock limit (`ulimit -l` or `LimitMEMLOCK`). Every
locked page is wiped before it is given back.

The parent secret that a guardian draws and the first step's child of it have such pages too, until the signing
key is derived. Both are gone before the guardian shows its pairing code. This hides nothing from somebody who takes the signing
key: the parent public key is public, and with it the parent secret can be computed.

A signature or a PIN check copies its secret to the stack for as long as it takes. That stack is not
locked, and is overwritten before the result is used, after a panic too. No parsed key and no copy in a
worker stays.

These are **not** locked:

- the request bodies of a serving guardian and the queue of relayed requests, which hold PINs. They are
  wiped after use, and so is the read buffer in front of a body. During setup the request with the PINs
  and the decoded PINs have locked pages, in the guardian and in the coordinator;
- the Argon2 matrix, 64 MiB for each hash. It is wiped;
- the TLS and kernel socket buffers, which hold the PINs in clear for a moment. During setup the programs
  erase allocations that the TLS library frees on the exchange thread. The kernel owns its socket
  buffers. Serving traffic uses the regular transport buffers;
- the Ed25519 key of the guardian's certificate, which each start draws anew and the channel key
  signs, the read credential, and the credentials of the backend and of the escape operator.

So keep swap and hibernation off on a guardian's host. Hibernation writes locked pages to the disk
too, and so does a snapshot of a virtual machine with its memory. Root on that host can read all of it.

## Tests

Pre-horizon timing and wire behavior are tested by the integration suites.
Read the [security policy](../SECURITY.md) for deployment limits.
