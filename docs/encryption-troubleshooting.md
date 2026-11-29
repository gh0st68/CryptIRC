# Encryption troubleshooting and release verification

This candidate adds **Encryption → Troubleshooting** to its locked and unlocked panels. The help is local, read-only text: it does not send messages, inspect secrets, modify keys or change trust. It is not a claim that a public release or any currently served instance already offers these controls.

## Release availability comes first

At this review snapshot, public `gh0st68/CryptIRC` main was `43a1ae70d1cc6b997694160782f1c4100697414c`, version `0.5.6`; its `static/e2e.js` has neither an unlock command branch nor an `/encrypt unlock` reference. Candidate base `e7eccbae5997a6b6711f2c5ff0424f3d6866f823` is version `0.5.30` in an isolated scratch checkout whose origin is another local scratch path, not GitHub. Those are distinct artifacts; a higher local version does not establish public availability.

First ask the operator whether a compatible release has actually been published and what web build each participant is actually receiving. A public fetch/update alone does not make an unpublished candidate or its commands available. If no compatible published release is available, stop and ask for release status; do not install an unaudited scratch candidate, guess commands or bypass encryption. Recheck availability at deployment time rather than treating this snapshot as a permanent statement about public main.

## “This shared-key message uses an older format”

The exact source path is `channelDecryptEx` in `static/e2e.js`: after checking the wire prefix, sender presence, available key/conversation slot, JSON envelope and nonce/ciphertext lengths, a **non-history** envelope with `env.v === 1` returns `{bad:true, verified:false, oldFormat:true}`. `_e2ePskShown` checks `oldFormat` before `bad`. This refusal occurs before authenticating/decrypting that envelope; the displayed sender is not authenticated identity evidence. It is not a vault-passphrase error, delivery acknowledgement or evidence that changing keys would help. Authenticated legacy history is a separate path, not a live compatibility bypass.

1. Once a compatible release is published, the sender of the unreadable message needs a compatible client on the instance they actually used. For incoming messages shown on the recipient’s device, that is the other sender, not automatically the recipient. If both people send incompatible messages, both senders need compatible builds.
2. For web/iPhone, the server operator follows that published release’s **documented web-only deployment** to rebuild/install the CryptIRC web binary and serve matching embedded web assets. Preserve the Lounge/IRC core (`irc_core`): **do not stop or restart it**, and do not perform a general server restart. Any web-process replacement requires the appropriate authorized deployment procedure; this help is not permission to deploy. `src/main.rs` serves the separately embedded `static/e2e.js` with `include_str!` and builds the application bundle from embedded page-controls, reactions and `app.js`. Copying source files alone does not change a running binary. The candidate’s `deploy/README.md` and `INSTALL.md` describe the split between web and core; use the applicable published release’s documentation, not an assumed generic update script.
3. Once the new build is actually served, reload the sender’s browser tab; reopen Safari/the installed web app if an old page remains active. Do not clear site data or keys. Each participant refreshes their own client. If they use different instances, each operator verifies the actual served build on their own instance, not merely a repository, binary version label or installer version.
4. For Electron, once a compatible release is published, update/restart the wrapper as documented and reload its connected server page. The wrapper loads the server’s web UI; a newer installer does not replace an outdated server’s encryption code. Confirm both client/server releases, actual served web builds and available controls are compatible. Do not downgrade.
5. Keep existing keys and verified identities. Once both sides are ready, the original sender resends the **original text as a new encrypted message**, on the same IRC network and conversation. Do not forward rejected ciphertext. Updating does not guarantee incompatible history can be recovered. Only messages the reader can authenticate and decrypt can be displayed.
6. Have the recipient confirm a fresh encrypted message is readable. An outgoing lock icon is local encryption status, not evidence of delivery or recipient decryption.

## Other categories

- **Locked:** only if the actual served build offers Unlock encrypted chats or `/encrypt unlock`, use that local control, complete its credential prompt, then wait for keys to load. If absent, ask the operator to verify published availability and the served build; do not type unsupported commands or assume a public fetch adds them.
- **Missing/wrong credential:** use the credential the local dialog requests; IRC passwords, vault passphrases, recovery codes and chat shared keys are different things. Check account and keyboard privately. A shared-key authentication failure may reflect a key/network/conversation mismatch or damaged data, not a wrong vault passphrase. If the required existing key source is unavailable, stop.
- **Identity/trust:** keep sending blocked; compare the full fingerprint/safety phrase over an independently trusted channel. Only accept after verification. An update does not authenticate a changed identity.
- **Delivery/connection:** check connection, nick/network and held/failed status before retrying; retries can duplicate. Do not use a plaintext alternative for a protected chat.

Never share passphrases, recovery codes, private keys or chat keys in chat, screenshots or support logs. Never reset/wipe keys, disable encryption or bypass trust to resolve these errors. Support needs only error category, client/server release, web build and which side sees it, not message contents or secrets.

## Verification scope

`node scripts/test-e2e-error-help.mjs` exercises the actual legacy-live refusal and display formatter plus locked/unlocked panel help with disposable DOM fixtures. It pins release-availability, build-specific control and core-preservation guidance. `node scripts/test-e2e-psk-live.mjs` exercises the help in real Chromium and current shared-key WebCrypto/IndexedDB paths with disposable keys, including durable replay protections, authenticated legacy history and live legacy refusal. Neither test contacts IRC or production accounts.

This change must be included in a **fresh Claude audit of the final merged release source, including all earlier and parallel changes**, before push/deploy. Reviewing this isolated patch is not combined-release approval. This document authorizes no deployment or production restart.
