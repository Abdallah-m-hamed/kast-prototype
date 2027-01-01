# KAST

New codebase. Demo only: not compatible with ElectionGuard, not for real elections.

## Status
Done: crypto, election rules, join links, storage, backup, XMPP layer and the CLI for account and election setup.
Not done yet: key ceremony, voting, tally and results in the CLI; complaints.

## Build and test
    cmake -S . -B build && cmake --build build
    ctest --test-dir build --output-on-failure

## Changes from the prototype
- Schnorr proof for every guardian coefficient.
- The election context is part of every proof.
- Each guardian's decryption proof is checked separately, so a bad one is named.
- Guardians compute the decryption challenge themselves; the collector sends none.
- Fixed-width number encoding and constant-time exponentiation.
Old and new data formats do not work together.

## What the caller must do
- Use a context that is unique per election, and a ballot tag tied to one voter's credential.
- Verify every ballot and reject repeats before tallying.
- Use a proof state once, and delete it before sending the response.
- Compute the joint key from the commitments; never accept it from the collector.

## Limits
- Secrets are held in std::string and are not wiped.
- Only exponentiation is constant-time; other BIGNUM operations are not.
- Not independently reviewed.

## Joining with a link
- Approval mode: a request waits until the admin accepts it.
- Automatic mode: needs a server domain, a deadline and a maximum number of voters.
- The admin locks and signs the voter list before voting opens. Guardians approve that list with the record.
- Share the link over a channel voters trust. Anyone who gets it can ask to join.
- The admin can still add fake voters: people should check the list.

## Guardian shares
- X25519, HKDF-SHA256 and AES-256-GCM, signed with the sender's Ed25519 key. Not reviewed.
- If a guardian's long-term encryption key is stolen, old shares sent to that guardian can be read.
- A bad share is refused, but there is no complaint process yet.

## Storage
- Linux/POSIX only. Secrets are readable by the owner only but not encrypted.
- Only one program at a time should use a store.

## Moving to another device
- The backup is locked with scrypt and AES-256-GCM. A weak password can be guessed.
- Export when you move, not long before: an old backup does not know about later approvals.
- After importing, stop using the old device for that election.

## Command line
Built when QXmpp is found. Run `./build/kast` for menus or `./build/kast help` for commands.
The XMPP account must exist on the server already. The password is asked each time (or KAST_PASSWORD for scripts).
Data is kept in ~/.local/share/kast (change with KAST_HOME).

## XMPP test
Needs QXmpp, a running server and two accounts.

    cmake -S . -B build -DCMAKE_PREFIX_PATH=$HOME/qxmpp-install && cmake --build build
    KAST_A_PASS=... KAST_B_PASS=... KAST_CA=/path/to/server.crt ./build/net_test

Optional: KAST_A, KAST_B (JIDs), KAST_HOST. Public data is readable by anyone who knows the JID.
Not handled yet: reconnecting, retries, acknowledgements, replay protection for messages.

## Election rules: open points
- Not anonymous: each ballot is signed with the voter's own key. Blind credentials must replace this.
- Public keys in the manifest must be checked by people (compare fingerprints); nothing does that yet.
- The collector can still leave ballots out. With a low minBallots, a small chosen record can expose a vote.
