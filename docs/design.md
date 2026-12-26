# taciturn: design

An ssh-agent for keys held by the Mac's Secure Enclave, or encrypted to it, for processes
that work unattended. This document says what taciturn is and why: the facts it rests on, the
design, the threat model, and the decisions with their dates. Fact and decision numbers
are stable; the code refers to them. A number that is missing was a fact or a decision
about something that no longer exists.

**Decided, not yet built.** v0.4.0 makes enclave keys only; the wrapped kind, `-kind`
and the deletion that asks the enclave for a reference first (decision 26) are in the
code after it. Of what is decided here, one thing is not in the code: the hardware
lane's question for the agent's task port (Tests). The change that brings it takes this
paragraph out.

## Why

The bot's key (`closer-claudio`) authenticates the Claude sessions' pushes and signs their
commits. It has to be unusable without this Mac's hardware, usable without a touch, and
usable while the screen is locked, since the sessions work when nobody is there. It was
first served by [Secretive](https://github.com/maxgoedjen/secretive), which fell short in
four ways:

- It is a GUI application built by someone else, which cannot be pinned, attested or
  reviewed the way the rest of the machine is.
- Its keys stop signing when the screen locks
  ([maxgoedjen/secretive#462](https://github.com/maxgoedjen/secretive/issues/462)).
- It enforces nothing about what a key is used for: any process that reaches the socket
  gets a signature for any host, any user, any namespace, through any forwarding.
- It cannot be inspected from a shell.

taciturn is the replacement: one Go binary, darwin/arm64 only, that is the agent and the
command line, keeps its keys in the Secure Enclave or encrypted to it, runs as a user
LaunchAgent, and signs only what a per-key policy allows. Its consumers are the sessions,
through their sandbox; its operator is a human, from a shell.

Through v0.4.0 every key is the enclave's, and so ECDSA P-256, the one curve it signs
(F1). In December 2026 the 256-bit curves were flagged (F20), and nothing stronger keeps
the key in the enclave: its other keys are ML-DSA, which the C API does not reach and
GitHub does not accept. So a key has a kind. An enclave key never leaves the chip, nothing
can take it out, and it is P-256. A wrapped key is P-521: it is kept encrypted to an
enclave key, so nothing uses it without this Mac's enclave, and it is decrypted in the
agent's process for the time of one signature. What that costs is stated where it is paid
(F27, Signing, the threat model).

### Goals

1. Private keys that nothing uses without this Mac's Secure Enclave, and that taciturn
   holds for no longer than a signature takes. An enclave key never exists outside the
   chip. A wrapped key is in the clear in one place: taciturn's process, on a thread made
   for one signature, from the enclave's decryption to the signature. Usable without a
   touch, usable while the screen is locked when the key says so.
2. A signature only for what the key is allowed to do: a named destination (host key and
   user), a named SSHSIG namespace, never through forwarding, never for an unknown shape of
   data.
3. Every use recorded: which process, which key, which destination, allowed or refused.
4. A command line to create, list, inspect, constrain, rotate, retire and delete keys, and
   to install the agent.
5. The fleet's standards: limen-onboarded, the book's testing shape, pinned and attested
   releases, minimal dependencies.

### Non-goals

- Touch ID, Apple Watch or passcode gates. A reflexive tap is theater for a bot; the
  human's YubiKey keeps its touch. Keys are made with private-key usage and nothing else.
- Replacing the human's agent or `SSH_AUTH_SOCK` for humans. taciturn exports nothing into
  anyone's environment; a client is pointed at its socket by `IdentityAgent`.
- Smart cards, PKCS#11, FIDO, key export. Keys in files in the clear, keys kept whole in
  the keychain (F26), and keys held in taciturn's own memory between two signatures.
- Linux, Windows, Intel Macs.
- ML-DSA keys, alone or in a composite: the Security.framework C API does not expose the
  enclave's, GitHub does not accept them (F20), and no OpenSSH release has
  `ssh-mldsa87-p384` yet (decision 23).
- An ssh client or server of taciturn's own. Both ends are stock OpenSSH.
- Host certificates. A server that presents one binds the session to the certificate,
  and a destination holds host keys, not an authority: nothing is listed for such a
  session, which is refused. `key allow` takes no key from a `@cert-authority` line and
  says so when the line covers the host. GitHub presents plain host keys.
- Notifications. The audit log is the notification; a first notification is the first
  step toward a macOS application.

## Facts the design rests on

**F1. The Secure Enclave signs ECDSA P-256 and nothing else usable here.** No ed25519, no
RSA, no other curve; its ML-DSA keys are CryptoKit's, which is Swift only. Every enclave
key is `ecdsa-sha2-nistp256`.

**F2. The sessions' ssh is packcloser/openssh.** It is built with P-256 since v10.6.1.2,
has P-384 and P-521 too (v10.6.2.2, `ssh -Q key`), and is signed with the team's
Developer ID since v10.6.1.6; its shipped configuration accepts no ECDSA form, so a
client that uses a taciturn key names the key's algorithm in `PubkeyAcceptedAlgorithms`
itself.

**F3. An enclave key has a wrapped form, and the wrapped form is the key to this
enclave.** A key made with `kSecAttrTokenID = kSecAttrTokenIDSecureEnclave` carries the
attribute `kSecAttrTokenOID` (wire name `toid`, a few hundred bytes): the key, wrapped by
this machine's enclave. It is useless on another Mac, and on this one any process that
holds it can have the enclave sign with it (F16). v0.1 kept that blob in a file; nothing
reads it today.

**F4. Rebuilding a key from its blob has a trap that makes a new key silently.**
`SecKeyCreateWithData(data, attributes)` with the token id in the attributes ignores `data`
and reads `kSecAttrTokenOID` from the attributes; when it is absent the call succeeds and
returns a different, fresh key. So the import of v0.2.0 through v0.4.0 put the blob in the
attributes and compared the rebuilt key with the stored public key before anything was
signed with it. A key looked up in the keychain is compared the same way
(`enclave.Load`), against substitution.

**F5. The access class is the key's own.** It is set when the key is made and nothing
changes it later.

**F6. The enclave is unreachable from inside the sessions' sandbox.**
`SecKeyCreateRandomKey` fails there with `-26276`. The agent is an unsandboxed process of
the user, and a session is meant to reach its socket and nothing else of it. What the
sandbox stops beyond that, and what it does not, is F26.

**F7. Locked-screen behaviour follows the class.** Measured with enclave keys; for a key
kept whole in the keychain, F25. A key made
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` signs from the first unlock after boot
until the next boot, screen locked or not; one made
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` signs only while the session is unlocked,
and cannot even be created while it is locked (`errSecInteractionNotAllowed`, `-25308`).
Read back from the keychain, the item of an enclave key has the class `dk` and carries
the class it was made with in its access control, which is what the enclave applies: the
lookup succeeds under a lock and the signature is refused.

**F8. The agent protocol carries the destination, and OpenSSH sends it.**
[RFC 9987](https://datatracker.ietf.org/doc/html/rfc9987) and OpenSSH's `PROTOCOL.agent`:

- Before it lists identities, `ssh` (8.9 and later) sends the `session-bind@openssh.com`
  extension: the server's host key, the session identifier, the host key's signature over
  it from the key exchange, and whether the connection is being forwarded. The signature
  makes the binding a proof of which server the connection is for.
- A public-key authentication request signs the session identifier followed by the
  `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 section 7), which names the user. When the server
  advertises it, GitHub among them, the client signs the host-bound form instead
  (`publickey-hostbound-v00@openssh.com`), which carries the server's host key after the
  public key.
- An `ssh-keygen -Y sign` request signs a blob that starts with `SSHSIG` and carries the
  namespace (`PROTOCOL.sshsig`).

**F9. The connecting process is identified without a race.** `LOCAL_PEERCRED` gives the
peer's uid, and `LOCAL_PEERTOKEN` its audit token, which `SecCodeCopyGuestWithAttributes`
turns into the code that connected: its path, its signing identifier, and a code
requirement evaluated against it. An audit token names one process image; a pid can be
reused and is read for the log only.

**F10. GitHub's macOS runners have no enclave.** They are virtual machines. The tests that
need the enclave run on a real Mac; CI runs everything else.

**F12. How the sessions reach an agent.** Their sandbox allows the unix sockets it lists
and denies reading the key store. `limen-install-agent` points `ssh` at the socket
(`IdentityAgent` in an included `ssh_config`, and `core.sshCommand`) and `ssh-keygen`
through a wrapper that sets `SSH_AUTH_SOCK` to it.

**F13. A bundled binary can keep enclave keys in the data-protection keychain.** A binary
inside an `.app` bundle that carries a provisioning profile granting
`keychain-access-groups`, launched by path, creates a permanent enclave key under the
access group, finds it again and signs with it.

**F14. Outside the access group the key is invisible.** The same binary re-signed ad hoc,
or any other program, gets `errSecItemNotFound` (`-25300`). Measured with enclave keys;
for a key kept whole in the keychain, F25.

**F15. The bundle is the unit.** A binary signed with these entitlements and run without
the profile beside it is killed at launch.

**F16. The keychain protects the item, not the material.** The blob of an enclave key
kept in the keychain, read by an entitled process, loads and signs in any process. So
taciturn reads none: the enclave package asks the framework for no attribute of a key.

**F17. A key rebuilt from a v0.1 blob is stored in the keychain with one `SecItemAdd`.**
The key, its public half and its GitHub registration stay what they were.

**F18. An enclave key of the locked class, kept in the keychain, signs with the screen
locked,** from the bundle.

**F19. A Developer ID signature with a Developer ID provisioning profile carries the
access group** as the development pair of F13 does. The released bundle has kept and used
the bot's key since v0.2.0 (2026-10-14).

**F20. The 256-bit curves are flagged, and GitHub takes ECDSA up to P-521.** An NSA
advisory of December 2026 has operators flag every elliptic curve but P-384 and P-521,
as [Filippo Valsorda reads it](https://words.filippo.io/nsa-advisory/); the advisory
itself was not read for this document, and no attack is public. GitHub's ssh server
names `ecdsa-sha2-nistp384` and `ecdsa-sha2-nistp521` among the signature algorithms it
accepts, and no ML-DSA type (its `server-sig-algs`, read 2026-12-05). P-521 is the
largest curve GitHub takes, and the curve of taciturn's wrapped keys.

F21 to F25 are about a P-521 key kept whole in the keychain, which taciturn does not do:
F26 is why. The thread and the stack of F23 are kept for a wrapped key as a precaution;
on that path nothing was found for them to clear (F27). They, F26 and F27 were measured
on macOS 27.0.1 (2026-12-12) with a P-521 key built from known bytes.
Where they say found, or not found: all of the process's writable memory was read for
sixteen bytes in a row of the key's scalar, at any offset of it, most significant byte
first or least. Fewer than sixteen bytes are not found by this, nor is a value held in
another form. The scanner was checked on the same Mac: it finds a copy of the key that
was put there, one with a byte written over, a nonce and a nonce's inverse that were put
there, and none once they are cleared. Earlier runs that looked for the whole scalar
only, two of them with a P-384 key, found the same places.

**F21. A P-521 key that is not the enclave's can be kept in the data-protection
keychain under the access group.** `SecItemAdd`, device-only class, no token; found by
its label in another process of the bundle, it signs with
`kSecKeyAlgorithmECDSASignatureMessageX962SHA512`.

**F22. The keychain hands such a key to the process whole, and the lookup leaves it
behind.** The signature is computed in the calling process. `SecItemCopyMatching` leaves
the key (04, X, Y, K) on the calling thread's stack, some 17 KiB below the call, and does
not clear it: it is still there after the reference is released, a hundred signatures
later. The bytes before it are the item under its DER name (`v_Data`), which is the
reply of the keychain's daemon as it arrived: the daemon held the key whole and sent it.
What the daemon keeps of it, and for how long, is in another process and was not
measured. The framework's key object holds the key in the heap while a reference is held
and clears it at release. Nothing else was found, whole or in part.

**F23. A stack that taciturn maps is taciturn's to clear.** With lookup, sign and
release on a thread made for one signature, on a stack mapped for it and locked in
memory, cleared whole and unmapped once the thread has ended, nothing of the key is found
in the process afterwards: not after one signature, not after a hundred. The last
signature's nonce and that nonce's inverse, from either of which the key follows, were
looked for the same way and found nowhere, not even in the signing stack before it was
cleared: the framework clears them, or holds them in a form this does not find.

**F24. Nothing keeps code in the access group from reading such a key out.**
`kSecAttrIsExtractable` false is accepted and ignored: `SecKeyCopyExternalRepresentation`
on the key, and `SecItemCopyMatching` with `kSecReturnData`, both return it.

**F25. Outside the access group such a key is not found; under a locked screen it
follows its class.** The same test binary run outside its bundle, with the linker's
signature and no entitlement, gets `errSecItemNotFound` for the reference and for the
data, as F14 has it for enclave keys. Under a locked screen (2026-12-12), with a lookup
made for each signature, at 15, 30 and 45 seconds into the lock: a key added
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` signed each time; one added
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` was refused each time, at the lookup, with
`errSecInteractionNotAllowed` (`-25308`), and signed again once the screen was unlocked.
The same run showed the lock two ways that do not depend on those keys: the window
server reported it, and an enclave key of the unlocked class was refused (F7). Read back,
the two items have the classes `cku` and `aku`. An earlier run in which a key of the
unlocked class signed had no such witness, and is not a result.

**F26. A session's sandbox stops the enclave, not the keychain.** Measured from inside a
session's sandbox. The bundle's binary starts there, with its access group. A process
there finds the keychain's daemon (`com.apple.securityd.xpc`) and is refused the
enclave's (`com.apple.ctkd.token-client`). From there, a key kept whole in the keychain
(F21) was stored, found, used to sign, read out and deleted, and the v0.4.0 agent started
on a store, a socket and an audit file of the session's own and answered a client. An
enclave key's item was seen there, with its attributes, and `SecItemDelete` removed it;
asking for a reference to that key failed with `-26276`, as making one does (F6). So what
a session cannot do with a key is what needs the enclave, and nothing else.

**F27. A P-521 key encrypted to an enclave key signs, leaves nothing that was found, and
is refused in a sandbox.** The key's bytes (04, X, Y, K: 199 bytes) are encrypted to the
public half of an enclave P-256 key with
`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM` (280 bytes: a
one-time public point in the clear, the ciphertext, a 16-byte tag; the cipher is AES-128
for a key of this size, by `SecKey.h`); after the encryption nothing of the key was found
in the process. Encrypting takes the public half and no secret, so whoever has that half
can write something the enclave key opens. To sign, on a thread as F23
has it: the enclave key decrypts (`SecKeyCreateDecryptedData`), the bytes become a key
(`SecKeyCreateWithData`) and are cleared, the key signs and is released. Nothing of the
key, of the signature's nonce or of that nonce's inverse was found after that: not in the
signing stack before it was cleared, not after a hundred signatures. A signature took
7.5 ms, thread and stack included. From inside a session's sandbox the same path was
refused at the reference to the enclave key (`-26276`), with the item visible there
(F26). The framework does not hold a key's bytes to one another: built from the public
point of one key and the scalar of another, a key is made, `SecKeyCopyPublicKey` answers
with the point that was given, and the signature it makes does not verify with that
point (2026-12-13, with a P-256 key made in software where the enclave key would be; the
encryption, written again from this description with other primitives, was decrypted by
the framework in the same run). Under a locked screen the enclave key carries the class,
and F7 holds (2026-12-24, macOS 27.0.1, the agent of v0.5.0-rc.2 as installed, by the
README's procedure): a key of the locked class signed through the agent and the
signature verified; one of the unlocked class was refused before it and after it, at the
decryption (`-25308`). Not measured: what the framework's own making of a P-521 key
leaves; and the enclave's side of any of it.

## The design

### Shape

One Go module, `github.com/forkcloser/taciturn`, one binary, `cmd/taciturn`, built with cgo
against `Security.framework` and `CoreFoundation.framework`.

```
cmd/taciturn/        the exit code; everything else is internal/cli
internal/cli/        the command line: parsing, dispatch, reporting
internal/enclave/    the Secure Enclave and the keychain: make, store, load, sign (cgo)
internal/keystore/   the records on disk: what each key is and may do
internal/policy/     the decision: facts in, allow or refuse out
internal/protocol/   the agent protocol: framing, requests, answers, signed data
internal/agent/      the server: socket, connections, bindings, dispatch, audit
internal/peer/       who connected: uid, audit token, code identity, parents (cgo)
internal/launchd/    the LaunchAgent: property list, install, uninstall, status
```

The packages below `cli` log nothing of their own and return errors on a few sentinels
each. The agent writes the audit log through the logger it is given.

cgo, because there is no other road to the enclave than Apple's frameworks, and with cgo
the C compiler checks every call and constant against Apple's headers. The alternatives
were purego (the same calls declared by hand and checked by nothing, in the one package
where a wrong attribute silently makes a different key, F4), Swift (a new language in the
fleet, for keys that no server the clients reach accepts yet: decision 23) and a helper
process (twice the surface).

### Keys

A key has a kind, chosen when it is made and never changed:

- `-kind enclave-p256`: made in the enclave, `kSecAttrKeyTypeECSECPrimeRandom`, 256 bits,
  `kSecAttrTokenIDSecureEnclave`, with an access control of
  `kSecAccessControlPrivateKeyUsage`. The chip signs; the key exists nowhere else.
  `ecdsa-sha2-nistp256`.
- `-kind wrapped-p521`: a P-521 key made by the framework in the command line's process,
  on a thread and a stack of the kind Signing describes, and encrypted there to an
  enclave key made for it alone, as above (F27). The enclave key is kept as an enclave
  key is; the encrypted P-521 key is kept in the record. The agent's process signs.
  `ecdsa-sha2-nistp521`.

There is no default kind. The record does not name the kind: it is read from the public
key's algorithm and from whether the record carries an encrypted key. P-256 without one
is the enclave's, P-521 with one is wrapped, and a record that is neither is refused
whole. So a record cannot say one thing and hold another. A lookup always names the
enclave's token, so an item under a key's label that is not the chip's is not found.

A kind is three things: the algorithm the key speaks, where its private half is, and how
a signature is made. The store, the policy, the agent's decisions and the audit log know
the first and nothing of the other two, which are the enclave package's alone. That is
where a kind is added (What is expected to be added).

Either kind is made in the class the operator chose (F7):

- `-use locked`: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. Signs while the
  screen is locked, until the next boot. The bot's choice.
- `-use unlocked`: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

There is no default; the flag is required, so the choice is written in the command. For
a wrapped key the class is its enclave key's: the P-521 key can be used when the enclave
agrees to decrypt it.

The enclave key, of either kind, is then stored in the data-protection keychain under the
access group `<team>.org.forkcloser.taciturn`, labelled and tagged with the fingerprint of
the key the agent serves (F13): its own for an enclave key, the P-521 key's for a wrapped
one. The group is read at run time from the process's own `keychain-access-groups`
entitlement: the entry that ends in `org.forkcloser.taciturn`. A process without one,
which is any build run outside the signed bundle, cannot store, load or delete a key and
says so. The keychain tells keys apart by their own attributes, not by the label, so the
label's uniqueness is taciturn's to keep: a lookup precedes every store. What the item
holds is the chip's wrapped form of the enclave key (F3). Nothing of a P-521 key is ever
given to the keychain (F26).

What is on disk, under `~/Library/Application Support/taciturn/keys/` (directory `0700`,
files `0600`, written atomically), is one record per key, `<fingerprint>.json`: the name,
the creation time, the class, the public key in OpenSSH wire form, the policy, the
fingerprints a rotation links, and for a wrapped key the P-521 key as its enclave key
encrypted it. No key material in the clear. The encrypted key opens with a reference to
its enclave key and nothing else, and that reference is given to the access group alone
(F14) and to no sandbox (F26). The public half of that enclave key is written nowhere by
taciturn. The fingerprint is `SHA256:` and the digest of the public key, the string
`ssh-keygen -l` prints. A store that is not private, or a record that does not agree
with its own public key, is refused whole.

The agent reads the store on every request, so a change made by the command line is live
at the next request, with no signal and no second copy of the state.

Deleting a key asks for a reference to its enclave key first. When it is given, the
keychain item goes, then the record. When no item is there, the record goes and the
command says so. When the reference is refused, as it is in a sandbox (F26), nothing is
deleted and the command fails: a wrapped key's record is the key. A build outside the
signed bundle is given no reference either, and deletes nothing. This binds the binary
that does it and no other: every release from v0.2.0 through v0.4.0 holds the access
group and removes the item on the keychain's word (Threat model). The public key stays
registered on GitHub until a human removes it, which `key delete` says.

A v0.1 store kept the blob of F3 in `<fingerprint>.blob` beside the record. v0.2.0
through v0.4.0 had `key import`, which moved such a key into the keychain (F17) and
deleted the blob file; the command is gone (decision 15), and a key still in its blob
file is imported with v0.4.0 before this version replaces it. The store reads no blob
file: `key delete` removes the one beside the record it deletes, and `doctor` names a
key that still has one, the file being that key to whoever reads it (F3).

### Policy, and the decision the agent makes

Per key, in its record, set by the command line:

```json
{
  "destinations": [
    {"user": "git", "host": "github.com", "hostKeys": ["AAAAC3NzaC1lZDI1NTE5AAAAI…"]}
  ],
  "namespaces": ["git"],
  "peers": [
    "path=/Users/me/Library/Application Support/hermetic/store/pkgs/github_release/github.com/packcloser/openssh/*/*/*/bin/ssh",
    "path=/Users/me/Library/Application Support/hermetic/store/pkgs/github_release/github.com/packcloser/openssh/*/*/*/bin/ssh-keygen"
  ]
}
```

- `destinations`: where the key may authenticate. `host` is a label for the listing; the
  host keys, each a public key blob, are what the protocol carries and what the decision
  compares (F8). `key allow NAME -user U -host H -known-hosts FILE` copies the host's keys
  out of a known_hosts file, leaving out one the file marks `@revoked` for the host. A
  hashed name is read as ssh reads it: it names the host when it is the whole of the
  line's host field, and a line that mixes a hash with other entries is not the host's by
  that hash. A line that holds the host under a `!` too is not the host's either, nor is
  one with a hash ssh would not have written or a pattern too long for it (1023 bytes).
  A `@revoked` line is read the same way, but for one with a long pattern, which still
  takes its key away where ssh would not: that leaves fewer keys, never more.
- `namespaces`: the SSHSIG namespaces the key may sign in (`git` for commits and tags).
- `peers`: who may ask. An entry is `any`, or `path=` and a glob matched against the
  path of the peer's main executable, which is what the audit log records too (for an
  app, the executable inside its bundle, never the bundle's directory), or a
  code-signing requirement in Apple's requirement language, evaluated on the peer (F9). A
  peer whose path the framework does not give is named by no `path=` entry, whatever the
  glob. The list is the creator's statement, required at
  `key create`; taciturn assumes nothing and ships no default. An entry is checked when it
  is given, as the agent will read it, since the agent treats what it cannot read as
  unsatisfied. `key create` and `key peers` say of a `path=` entry that names a directory,
  an app's bundle say, that it admits nobody. A path names a file, and proves nothing about what the file is: it is the
  entry for a client with no signature to name. A requirement names the signer.

What the peer check is worth: it stops a client that speaks the agent protocol itself. A
process that drives an allowed client is bound by the rest of the policy, not by this.

The agent's decision, per connection. The first rule that applies ends it.

1. The peer's uid is not the agent's: the connection is closed.
2. `session-bind` arrives: the host key's signature over the session identifier is
   verified with that key (`x/crypto/ssh`). The binding is recorded, with whether it is
   for forwarding. A signature that does not verify, anything malformed, or a second
   binding that is not the first again, refuses the binding and marks the connection,
   which from then on lists nothing and signs nothing.
3. A connection bound for forwarding lists nothing and signs nothing: a key never
   travels through a forwarded agent.
4. `request-identities`: on an unbound connection, the keys whose policy allows anything;
   on a connection bound for authentication, the keys with a destination that carries the
   bound host key. A retired key is never listed.
5. `sign-request` on a connection bound for authentication: the data must be a
   public-key authentication request, plain or host-bound, for this key and its algorithm,
   with the bound session identifier, naming the bound host key when it is host-bound,
   for a user that a destination with the bound host key allows; and the peer must be one
   the policy names. Then the signature is made.
6. `sign-request` on an unbound connection: the data must be an SSHSIG request in a
   namespace the policy allows, and the peer one the policy names. An authentication
   request on an unbound connection is refused: a client that does not bind is no OpenSSH
   since 8.9.
7. Any other request, `add`, `remove`, `lock` and the rest, and any extension but
   `session-bind` and `query`: `SSH_AGENT_FAILURE`. The agent is read-only to its clients.
8. A message that cannot be read, or one over 64 KiB, or a connection silent for ten
   seconds: the connection is closed.

Every request leaves one audit record, allowed or refused. A refusal tells the client
nothing but `SSH_AGENT_FAILURE`; the reason is in the log.

What this buys: a process that reaches the socket can make the bot authenticate to
github.com as `git` and sign in the `git` namespace, and nothing else. The repositories'
rulesets then bound what a commit or a push can do.

### Signing

An enclave key: `SecKeyCreateSignature` with
`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`. The framework hashes, the enclave
signs. A wrapped key: its enclave key decrypts the record's encrypted key, the framework
builds a P-521 key from the bytes, and the same call with
`kSecKeyAlgorithmECDSASignatureMessageX962SHA512` hashes and signs, in this process
(F27). The enclave package returns the pair (r, s); the agent answers in the key's own
wire form.

A wrapped key is in the process while it signs, so how it is handled is part of the
design, for both the agent and the command line:

- **Go never has it.** No function of the enclave package returns a private key, its
  bytes, or a reference to one. What crosses into Go is the label, the encrypted key and
  the message going in, and the signature and the public key coming out.
- **One thread and one stack per signature.** The C side maps a stack (a megabyte over a
  guard page), locks it in memory so that no page of it goes to the swap file, and
  starts a thread on it with every signal blocked. On that thread it asks the keychain
  for the enclave key by its label, has it decrypt, builds the P-521 key and clears the
  decrypted bytes at once, compares the key's public half with the record's, signs,
  checks the signature with a key built from the record's public half alone, and
  releases the key on every way out. The two checks are what make a record written by
  someone else harmless: an encrypted key can be made by whoever has the enclave key's
  public half (F27), and one that is not the record's own key gives no signature. The
  comparison alone would not do: the framework builds a key from bytes whose public
  point is not their scalar's, and gives that point back as the key's public half (F27).
  When the thread has ended, the whole stack is cleared and unmapped (F23). The thread
  that asked touches no key. The stack's mapping carries a tag of taciturn's own, the
  first of those the system keeps for an application, which tells it from every other
  mapping of the process.
- **No stack, no signature.** When the stack cannot be mapped or locked, or the thread
  cannot be made, the request fails. A wrapped key never signs on the thread that asked.
- **Nothing is kept.** No key, no decrypted byte and no reference outlives its
  signature; the next one starts from the record.
- **A private key's bytes are asked of the framework once, when the key is made.** `key
  create` and `key rotate` have the framework make the P-521 key, on such a thread, take
  its bytes with `SecKeyCopyExternalRepresentation`, encrypt them to the enclave key and
  clear them. Three calls give a private key's bytes: that one, `SecItemCopyMatching`
  with `kSecReturnData` (F24), and `SecKeyCopyAttributes`, whose answer for a key that is
  not the enclave's carries them. So the rule is a list of what is allowed, not of what
  is forbidden: a test reads the package's source and fails on any name of the framework
  that is not a call on the package's list, in the function the list names and as many
  times as it says. On that list the first call is made on a private key in the one
  place above, and `SecKeyCopyAttributes` and `kSecReturnData` are nowhere at all.
  What the test holds is the names, where they are written: one must be written
  whole and called, and the other ways the language has to write one fail, a block
  among them. It holds them in all the C the package is built from, by failing on C it
  would not read: a file of another kind in the directory, C handed over by a Go file in
  any way but the one comment above its one `import "C"`, a header from outside the
  directory that is not a system one, a `#cgo` line other than the package's one. The
  calls that find a function by its name while the program runs fail too, as far as the
  test knows them. A source can be written in more ways than a reader knows, so a second
  test asks the build: it fails on any name that an object of the package's C leaves to
  the linker and that is not on a list, the listed calls and the other functions and
  constants the C uses. A function defined anywhere but in the C that was read is such a
  name wherever the call to it is compiled. The test reads two sets of objects and makes
  neither from a copy of the C. The first is the ones the go command builds the package
  into, on the machine the test runs on; the go command also tries to link them with the
  system alone, and the test fails where it could not. The second is the ones the test
  compiles from the files cgo writes for the package, with the build's flags and then no
  optimisation and every function kept, so that the compiler leaves out nothing it could
  reason away. A call written in that C is in neither only where it is not compiled at
  all, taken out by a constant or by a macro. The constants a compiler sets by how it is
  asked to compile, the file's name, the time, whether it is optimising, what it knows
  of an object's size, are spelled with names the compiler keeps: the first test fails
  on every name that begins with an underscore but the one the C needs, and on every
  conditional line but a header's own guard. A third test holds what the package's Go
  takes from its C to a list in the same way. What the three do not hold: a call reached
  by another name inside the C that was read, a listed function called from a new place
  or kept as a pointer and called through it; a name of the system's that another part
  of the program defines in the system's place, since it is the package that is read and
  not the program; and a call that is compiled where a release is built and not on the
  machine of the test, because the system's headers there, or the flags the C compiler
  is given there, make a constant or a macro another thing. All three are what the
  review of a change to that C, or of new C anywhere in the module, reads for.
- **No core file.** Every taciturn process sets its core size limit to zero, soft and
  hard, before it does anything else.

What this does not do:

- For the few milliseconds of a signature the key is in the agent's process: as the
  decrypted bytes until they are cleared, and in the framework's key object, both in the
  heap, which nothing here keeps out of the swap file.
- The framework is Apple's. What it leaves behind is measured for what F27 says was
  looked for, by the hardware lane on the macOS of the day (Testing), and a place found
  stops a release. A value the framework holds in another form is not found by it.
- What making a key leaves in the command line's process is not measured yet (Testing).
  That process ends when the key is made.
- What a crash report of the agent holds is not measured. A report carries the crashed
  thread's registers, and any program of the user can crash the agent with a signal. The
  signing thread takes no signal sent to the process; nothing more is claimed.
- The encryption that keeps a wrapped key at rest is P-256's, the curve F20 flags, with
  AES-128 (F27). No server sees it, and what it is worth against a break of P-256 is in
  the threat model.

### The socket and the process

- A user LaunchAgent, `org.forkcloser.taciturn`, `RunAtLoad`, `KeepAlive`, running
  `taciturn agent` in the foreground. `taciturn install` writes the property list with the
  binary's real path, since launchd starts it with `HOME` and the system `PATH` and
  resolves nothing, and loads it; `uninstall` unloads it. After an upgrade to another
  package directory, `install` again.
- The socket is `~/Library/Application Support/taciturn/agent.sock`, mode `0600`, in a
  directory the agent creates `0700`. A stale socket file is unlinked at start; a lock
  file beside it makes a second agent refuse to start.
- One goroutine per connection, at most 64 served at once, a ten-second idle deadline, a
  64 KiB bound per message. Nothing is shared between connections but the store.
- At SIGINT or SIGTERM the listener closes, the connections in flight finish and the
  socket file goes.
- The core size limit is zero, soft and hard, before a command reads its arguments (Signing).

### The audit log

One line of JSON per request, `log/slog`, appended to
`~/Library/Logs/org.forkcloser.taciturn/audit.log` (mode `0600`): the time, the connection,
the peer's pid, path, signing identifier, cdhash, whether its signature was valid, its
parents as far as the system gives them, the request, the key, the binding, the user of an
authentication or the namespace of an SSHSIG request, `allow` or `refuse`, and the rule
that decided. The cdhash and the identifier are read from the code at the peer's path, for
the reader; nothing decides on them or on the parents. The enclave is not asked about
anything a rule refused, so the log is also the record of what was not signed.

`taciturn log` prints it, one line per record; `-follow` keeps reading; `-key NAME` keeps
one key's records; `-json` passes the lines through.

The log is not rotated. On the machine it was written for it grew by about 0.7 MB a day
(25 MB and 26 831 records in five weeks, 2026-11-17).

### The command line

```
taciturn agent [-audit FILE]         serve the socket in the foreground (what the LaunchAgent runs)
taciturn install | uninstall         the user LaunchAgent, org.forkcloser.taciturn
taciturn status                      the LaunchAgent and the socket
taciturn doctor                      the enclave, the store, every key, the agent: one report
taciturn log [-follow] [-json] [-key NAME] [-audit FILE]
taciturn version | help

taciturn key create NAME -kind enclave-p256|wrapped-p521 -use locked|unlocked -peers ENTRY[,ENTRY]
taciturn key list [-format console|json|ssh]
taciturn key show NAME [-format console|json]
taciturn key allow NAME -user USER -host HOST -known-hosts FILE
taciturn key disallow NAME -host HOST
taciturn key peers NAME [-add ENTRY] [-remove ENTRY]
taciturn key sshsig NAME -namespace NS [-remove]
taciturn key delete NAME -yes
taciturn key rotate NAME [-kind KIND]
taciturn key retire NAME
taciturn key signers NAME -principal EMAIL
```

A key command takes, for a key that exists, its name or its `SHA256:` fingerprint. The
key commands, `agent` and `doctor` take `-store DIR`; `agent`, `status` and `doctor` take
`-socket PATH`. The exit code is 0 when the command did what it was asked, 1 when it
refused or failed, 2 for a command line it could not read. Every command
but `agent` is a process over the store; none talks to the agent. `create`, `rotate`,
`delete`, `doctor` and every signature of the agent need the enclave, which
answers only to the signed bundle, outside any sandbox (F26).

Flags are parsed with the standard `flag` package. The module's dependencies are counted
(below), and a flag parser is not worth one more in a binary that holds signing keys.

### Key rotation

A rotation is two edits to an allowed-signers file that commute, never a deletion: the
successor is added with `valid-after` at its creation, and the retired key gets
`valid-before` at its retirement (`ssh-keygen(1)`, ALLOWED SIGNERS). What the old key
signed before that instant verifies forever; what it signs after is refused.

taciturn owns the local half:

1. `key rotate NAME` makes NAME's successor with the same class and policy, and the same
   kind unless `-kind` names another, names it `NAME` and the current key `NAME@<date>`,
   links the two, and serves both, so a session in the middle of a push keeps working. It
   prints the successor's public key. A key whose successor is in the store is not
   rotated again: its successor is, unless that one is retired, and then neither is. A
   key whose successor was deleted is rotated again, under the name it has by then:
   the new key is `NAME@<date>`, and plain `NAME` does not come back by itself. A
   successor of another kind has another algorithm, and a client uses the key whose
   algorithm its `PubkeyAcceptedAlgorithms` (F2) names: it names both to use either, or
   the old one's until it is switched to the new one's. That file is the installer's
   (F12).
2. The successor is registered on GitHub as an authentication key and a signing key, by a
   human logged in as the key's account. taciturn holds no GitHub credential.
3. `key signers NAME -principal EMAIL` prints the key's allowed-signers line, with its
   window. Where the line goes, and how a fleet of repositories takes it, is not
   taciturn's.
4. `key retire NAME@<date>` stops the agent serving the old key; its record and its
   keychain item stay until `key delete`.

### What is expected to be added

The keys taciturn can serve are bounded by what GitHub and the released OpenSSH accept,
and both will move. What is built so that taciturn follows without being rebuilt:

- A kind is the enclave package's (Keys). A composite key such as `ssh-mldsa87-p384`,
  encrypted to an enclave key as a P-521 key is, or a key the enclave holds through
  another API than the C one, is a kind: its algorithm in `protocol`, its making and its
  signature in the enclave package, one line in the store's rule of what a kind's record
  holds, and no change to the policy or the audit log.
- How a wrapped key is encrypted is that kind's own. Encrypting it to a second enclave
  key of another family as well changes that kind and its records, and nothing else.
- A certificate is a second public form of a key, issued by whoever the servers trust:
  the agent would list it beside the key and sign the requests that name it. That
  touches the listing and rule 5, and no kind. It is not designed here, and nothing here
  ties it to one issuer.

### Threat model

| Adversary | Can | Cannot | Why |
|---|---|---|---|
| Code in a session (sandboxed, same uid) | connect to the socket; get signatures within a key's policy; run a binary signed with the access group, on a store, a socket and an audit file of its own; **delete a key's keychain item**, with a release from v0.2.0 through v0.4.0 or any other such binary that deletes on the keychain's word (F26) | make a key, use one or take one out, with any binary: each needs the enclave (F26, F27); read the store; forward the key | the sandbox, which does not give the enclave's daemon; the policy. Nothing, for the deletion |
| A process of the user outside any sandbox | everything above; drive an allowed client; read the records, and rewrite one, after which the agent signs what the rewritten policy allows; crash the agent with a signal and read its crash report | use a key without the agent (F14); extract an enclave key; decrypt a wrapped key, whose record it can read. Read a wrapped key out of the agent's memory while it signs: expected, not measured here | the access group, the enclave. For the agent's memory, the hardened runtime: the agent carries no `get-task-allow`, and macOS is expected to give its task port to no other process of the user, which the lane's test of it has yet to show (Testing). What the crash report holds is not measured either (Signing) |
| Code signed by the team with the access group, outside any sandbox | sign with a key, without the agent; **decrypt a wrapped key and take it away** | extract an enclave key | the enclave. Nothing, for a wrapped key: whoever can sign code as the team with the profile has the key |
| Root on this Mac | everything the user can | extract an enclave key. A wrapped key: not claimed | the enclave. Between root and a wrapped key stand macOS's own protections of a hardened process and of the keychain's access groups, which this design does not measure |
| A disk image, a backup, another Mac | nothing, while P-256 holds | | the enclave wraps an enclave key for itself (F3), and a wrapped key is encrypted to an enclave key. With a break of P-256, the record and the public half of that enclave key open the wrapped key; taciturn writes that public half nowhere, and what the keychain's own file holds of it is not measured |
| A server the bot connects to | learn the public key; be authenticated to only if its host key is in the policy | replay: every signature covers a fresh session identifier | the protocol |
| A forwarded agent on a remote host | nothing: refused at the binding | | rule 3 |

What the wrapped kind gives up against the enclave kind, in one place: the key is in the
agent's process for the time of each signature; code signed by the team, outside a
sandbox, can decrypt it and take it away; root is not claimed to be kept from it; and at
rest it is kept by P-256, the curve F20 flags, against whoever has the record and the
public half of its enclave key. What it buys is the curve a server sees (F20).

What F26 leaves open: a session can destroy a key, and can do nothing else with it. A
key whose item is deleted is gone, an enclave key and a wrapped key alike, and the bot
stops pushing until a human makes a key and registers it. Nothing is signed and nothing
leaves the Mac by it. The releases from v0.2.0 through v0.4.0 are the means: they hold
the access group, they are signed and public, and they run in a sandbox. Later binaries
ask for a reference first (decision 26), which a sandbox refuses; that does not take the
earlier ones back. What does is having no such binary within a session's reach: the
earlier releases withdrawn from GitHub once the machines are pinned to a later one, and
their copies removed from each Mac's package store. Their signatures stay good, so a
copy kept somewhere else still deletes. Moving the keys to an access group that no
published binary holds would end that too; it is not done, because what it prevents is
an outage and not a theft. The hardware lane's test bundles are signed for development
with the same group, and are removed after a run for the same reason. Whether a session
can sign code as the team, and so make a binary with the group, is not measured. That
the sandbox refuses the enclave's daemon is a fact about the sandbox of the day and not
a promise of it (Testing).

Not addressed, by design: a compromise of the user account outside the sandbox, root, and
a compromise of the sandbox itself. The policy is a file of the user's: the access group
keeps the key behind the agent, and the store's mode and the sessions' sandbox keep the
policy from a session, not from the user's other programs. Whatever is signed, the key's
damage is bounded by the rulesets, and the key is revoked in a click.

A peer entry that is a path is as strong as the path: whoever can write the file there is
the peer. A requirement on a client that loads code at run time (OpenSSH's `ssh` loads a
PKCS#11 provider when told to) admits that code too. Neither gets more than the policy
gives a caller that drives the client.

### Distribution

- taciturn ships as `Taciturn.app/Contents/{Info.plist, embedded.provisionprofile,
  MacOS/taciturn}` (F15), bundle identifier `org.forkcloser.taciturn`, signed with the
  team's Developer ID, hardened runtime, timestamped, with a Developer ID provisioning
  profile (F19). It is a command-line tool that lives in a bundle: launched by path, never
  through Launch Services, so it is not notarized.
- A release is a signed tag, made by `just do release vX.Y.Z`, and limen's Apple release
  lane, `limen-release-apple.yaml`, called at a limen commit from `release.yaml`. The
  lane's `sign` job runs in the `release` environment, which admits `v*` tags only and
  waits for the owner's review; it holds the certificate and the profile with a read-only
  token, runs this project's `package`, and publishes nothing. Its `publish` job holds no
  Apple secret: `verify-assets` checks the archive, the bundle's signature and the version
  it reports, then goreleaser checksums the one asset,
  `taciturn_<version>_darwin_arm64.tar.gz`, signs the checksums keyless with cosign and
  publishes, and GitHub's build provenance attestation covers the asset and
  `checksums.txt`. The signer of both is the lane's workflow, with this repository as the
  source; the commands that verify a release are in the README.
- Machines pin it through hermetic as a `github_release` package with its attestation and
  checksum, in limen-install's registry; the LaunchAgent runs the package's real path.

### Testing

The book's shape: for each package a contract in `contract_test.go`, a bounded walk, and a
fuzz target where bytes are decoded; black-box, through the package's own surface.

- `protocol`: every message at its edges and truncated at every field, round trips, and
  x/crypto's encoder and decoder as an oracle written by other hands.
- `policy`: the decision table as a bounded walk over binding state, request shape and
  policy, and a fuzz target against the rules as this document states them.
- `keystore`: every sequence of up to four writes over two keys against a model; modes,
  corruption, bounds.
- `agent`: a real client over a temporary socket for listing, binding and every refusal;
  OpenSSH's own `ssh-add` and `ssh-keygen` at the socket.
- `cli`: through its one entry point.
- The hardware lane, `just test-hardware`, on a Mac outside any sandbox: it builds the
  test binaries of the packages `hack/test-hardware.sh` names, wraps each in a bundle
  signed with the Apple Development identity and a development profile, and runs it. It
  holds what needs the enclave and the entitlement: for each kind, make, store, load in
  another process, sign and verify, and the lookup from outside the bundle that finds
  nothing (F14); and the agent end to end, with
  packcloser/openssh's `sshd` on the loopback and its `ssh` pinned to the agent's key: a
  named destination logs in on a host-bound signature, an unnamed host key gets an empty
  listing, and a forwarded agent sees nothing. Elsewhere those tests skip and say why.
- The memory of a wrapped key (F27) is the hardware lane's too, and gates a release. A
  second process builds a key from bytes it keeps, and encrypts it to an enclave key. In
  the process measured, which never has those bytes, the package's own signing path is
  run a hundred times, and all of the process's writable memory is then read for sixteen
  bytes in a row, at any offset and in both byte orders, of the key, of the last
  signature's nonce and of that nonce's inverse. The second process computes those two
  from the signature, and says of the three values only a salted hash of each of their
  sixteen-byte windows, to compare with the hash of every window of the memory read: the
  process measured holds none of them. One place found fails the lane, and so does a
  piece of memory the scan was refused. The scanner is then checked on those very
  values: the second process gives each in two halves, and the scan finds it where it is
  put, finds it with a byte written over, and finds nothing once it is cleared.
- That the stack of a use is unmapped is asked by its tag: over sixty-four more uses, a
  stack is seen mapped under the tag while they run, and nothing is under it once they
  are done that was not before. The size of the process's memory is not asked: the Go
  runtime starts threads of its own while a use waits, each with megabytes of stack.
- The same is done after the package's own path has made a key, whose bytes nobody
  chose. Making a key takes the public half of the key it is encrypted to and nothing
  else of it, so that key is a P-256 key whose private half the second process alone
  has: the new key is opened there, and the process measured could not open it.
- And after a hundred refusals: the signing path given another key's public half as the
  record's builds the key, finds it is not the record's and signs nothing, which is the
  way out a record whose public key was replaced takes. The memory is read for the key.
- What these do not look for: what opens the encrypted key, the secret the two P-256
  keys share and what is derived from it. With an enclave key that is computed in the
  enclave; with the software key of the tests it is in the process, and is not measured.
- All run wherever the tests run, the first and the third with a P-256 key made in
  software where the enclave key would be. `internal/memscan` is the scanner; only tests
  import it. Its own tests show it on a block of malloc's and on memory mapped for the
  test, with the value lying over the end of each of the scan's reads, and show it
  counting a piece of memory it cannot read; they do not show it on a thread's stack, on
  Go's heap, or on a region larger than the tests map.
- The lane asks, from a process outside the bundle, for the agent's task port, with
  `task_for_pid` and with `task_read_for_pid`, and fails if either is given.
- The source test of Signing: every name of the framework in the package's source is a
  call on the package's list, in the function the list names, and C the test would not
  read fails it; as the go command builds it on the test's machine, and compiled again
  with nothing left out, that C leaves to the linker only the names of a list; the
  package's Go takes from it only the names of a list. A call reached by another name
  inside that C is not followed, and what another machine's headers or flags would
  compile is not seen.
- What a sandbox stops (F26) is not the lane's to show, since the lane runs outside any
  sandbox. It is a procedure, in the README, run from a session at every macOS major and
  whenever the sessions' sandbox changes: with the lane's bundle, an enclave key and a
  wrapped key that were made outside are asked for from inside, and neither may sign,
  nor be deleted by the binary under test.
- The locked-screen claim (F7, F18) is a manual procedure, in the README, run for each
  kind at every macOS major. The run holds a key of the unlocked class beside the one of
  the locked class: its refusal is what shows the screen was locked.

### Dependencies

`go.farcloser.world/filesystem` (atomic writes, advisory locks, the socket path
bound, the home directory), `golang.org/x/crypto` (SSH keys and signatures, host-key
verification), `golang.org/x/sys`. The lint overlay's depguard allows these three and
the standard library. What `key list` and `key show` print is the command line's own,
over the standard library.

## Decisions

Each was put with its alternatives; the answer and its reason stand here.

2026-10-12:

2. **The bot key's class is `AfterFirstUnlockThisDeviceOnly`**: it signs while the screen
   is locked, until reboot, so unattended sessions finish their pushes.
3. **Who may ask is stated per key at creation, with no default.** `key create` refuses
   without `-peers`; the installer that sets the client up names it. A default that a
   release changes is a policy nobody stated. `-peers any` turns the check off for a key.
4. **An authentication signature on an unbound connection is refused.** Only SSHSIG
   requests are answered unbound.
5. **An own protocol loop**, not `x/crypto/ssh/agent.ServeAgent`: a 64 KiB bound, a
   dispatch that refuses by default, binding state per connection.
6. **The names**: `taciturn`, `org.forkcloser.taciturn`,
   `~/Library/Application Support/taciturn/{keys,agent.sock}`,
   `~/Library/Logs/org.forkcloser.taciturn/`.
7. **packcloser/openssh is the bot's only ssh**, with P-256 (F2).
9. **GitHub key registration stays manual**: no token of the bot at rest anywhere.
10. **Rotation: taciturn local, the fleet's files elsewhere**, on the allowed-signers
    validity window, never a deletion.
11. **cgo, not purego.**

2026-10-13:

12. **Keys live in the data-protection keychain under `<team>.org.forkcloser.taciturn`**,
    permanent, labelled by fingerprint. The record file stays; no blob is written, and
    the agent exports no key material (F16). This replaced the blob file of v0.1, which
    was the key to any process that could read it (F3).
13. **taciturn ships as `Taciturn.app`**, Developer ID signed with an embedded Developer
    ID provisioning profile, launched by path (F13, F15).
14. **The release is signed in CI and not notarized**: the bundle is launched by path,
    never through Launch Services. Where the signing credentials live is decision 18.
15. **Existing keys are imported, not rotated** (F17): `taciturn key import`, once per
    machine. The command was in v0.2.0 through v0.4.0 and is removed since (2026-12-23):
    it served the keys of v0.1 alone, and it was the one reason the enclave package read
    a key's blob (F16).
16. **The access group is read from the entitlement at run time**; no team identifier is
    in the source.
17. **Peers are named by requirement once the client is signed**: packcloser/openssh's
    binaries carry a Developer ID signature since v10.6.1.6, and a key's path entries are
    the operator's to replace.

2026-11-01:

18. **The release runs on limen's Apple lane, and the signing secrets are the `release`
    environment's.** A repository secret reaches any workflow run in the repository's own
    context that names it; the environment's reach a run on a `v*` tag after the owner's
    review, in a job that publishes nothing.

Recorded 2026-11-17:

19. **The standard `flag` package**, not a parser from outside the standard library.

2026-12-06:

20. **A key has a kind, and the kind is read from what its record holds.** `enclave-p256`
    or `wrapped-p521`: the public key's algorithm, and an encrypted key present or not.
    No field names the kind, so none can disagree with the key.
21. **P-521 keys exist.** This takes back the non-goal "software keys" of 2026-10-12. The
    reason is F20: the enclave's only curve is flagged and nothing stronger stays in the
    chip. What is given up is in the threat model, in one paragraph. P-521 and not P-384:
    it is the largest curve GitHub takes, the work is the same, and nobody outside knows
    how the flagged weakness grows with size. That P-384 is the curve of
    `ssh-mldsa87-p384` adds nothing to a key of this kind.
23. **Stock OpenSSH at both ends, and no Swift for now.** No client or server of
    taciturn's own, and no bridge to the enclave's ML-DSA: GitHub takes no ML-DSA key
    (F20) and no OpenSSH release has `ssh-mldsa87-p384`. Each becomes a kind when a server
    the clients reach accepts it (What is expected to be added).
24. **`key create` requires `-kind`**, as it requires `-use` and `-peers` (decision 3): a
    default that a release changes is a choice nobody stated.

2026-12-12:

22. **A P-521 key is kept encrypted to an enclave key, and is in the clear for one
    signature at a time.** On 2026-12-06 it was to be kept whole in the keychain; that
    was never built, because a session's sandbox does not stop the keychain (F26). The
    key is never in Go's memory, and each signature has a thread and a stack of its own,
    locked in memory and cleared after (F23, F27). Without them, no signature. One call
    takes a private key's bytes, when the key is made; no core file; the hardware lane's
    memory scan gates a release.
25. **The bot's key is rotated to `wrapped-p521`** (`key rotate closer-claudio -kind
    wrapped-p521`), by its operator, on two conditions. The sessions' ssh configuration
    names the algorithm of a key the agent serves at every moment: both, or the old
    key's until it is switched to the new one's, the old key being served until it is
    retired. On 2026-12-12 this read "names both algorithms", which is one way of it.
    And a `wrapped-p521` key of the locked class has signed
    through the agent under a locked screen, by the README's procedure: a bot key that
    does not sign under a locked screen stops every session. F27 did not have it on
    2026-12-12, and has it since 2026-12-24.
26. **`key delete` asks for a reference to the key before it deletes, and deletes
    nothing when it is refused.** A sandbox refuses it (F26), and a wrapped key's record
    is not lost to a deletion that did not happen. This binds the binaries that carry
    it. The releases from v0.2.0 through v0.4.0 delete on the keychain's word, stay
    signed and public, and the keys stay in the access group they hold: a session can
    delete a key's item, and the threat model says so. Those releases are withdrawn, and
    their copies removed from the machines, once a release with this decision is what
    the machines are pinned to. A new access group was weighed and left: the harm is an
    outage that a new key ends.
27. **The record holds the encrypted key.** The keychain would put the access group in
    front of it, and would add an item to keep in step with the record. The access group
    already stands in front of the enclave key, without which the encrypted key opens
    nothing, and a record with its key is one file, written whole or not at all. With a
    break of P-256 the record is as safe as the public half of its enclave key, which
    the framework gives to whoever holds a reference, and so to the access group: the
    keychain in front of the record too would not add to that. Decision 12 keeps an
    enclave key's own blob out of files because that blob is the key to any process (F3,
    F16); this is not such a blob.
