# CryptIRC changelog

## v0.5.49 (December 2026)

- **New private chats show up when you come back to the app.** A private chat someone started while the app was in the background (minimized on a phone) could stay missing from the list until the app was fully closed and reopened: the app looked for new chats only once per start unless its connection had dropped. It now looks every time it comes back to the screen or reconnects (at most every 15 seconds).
- **Long encrypted messages are now compact.** A long Signal DM or shared-key channel message is encrypted once and the result is split over as few IRC lines as fit, instead of encrypting every 25–35 characters separately. A 370-character DM now takes 2–3 IRC lines instead of 10–12, a 3000-character one 11–16 instead of about 80–100. Your CryptIRC server puts the lines back together, so history, notifications, search, copy and print see one message.
- **No more flood disconnects.** Every chat line your CryptIRC sends (long and short messages, encrypted or not, reactions, encryption key answers) now goes at the pace the IRC server allows: UnrealIRCd and DALnet/Bahamut count bytes, EFnet/ircd-ratbox, Libera/Solanum, InspIRCd and Ergo count lines. Several long messages in a row, or many quick short encrypted messages, no longer cause lag spikes, lost lines or an "Excess Flood" / "RecvQ exceeded" disconnect. Your next message on the same network waits until a long one is out, so the order stays right; messages to your other networks are not held up by it. A typing notice that would have to wait is skipped.
- **Long messages take time on slow networks — and say so.** How fast a long message goes out is set by the IRC server: on EFnet, Libera, InspIRCd and Ergo about 1 line a second (a 3000-character message in 10–15 seconds); on DALnet/Bahamut, and on UnrealIRCd for a nick not identified to services, about 1 minute per 3000 characters, and several long messages in a row take several minutes (live: six messages of 1000–3000 characters took 3½–4 minutes). Meanwhile the message shows "⏳ sending… 3 of 11 parts, about 40 s left" (please don't send it again: the other person sees it once all its parts have arrived), and lines you type after it on that network show "⏳ queued" until it is out. Closing or reloading the page while lines are still queued asks first; if the page is closed anyway (or a phone drops the background tab), its conversations mark those lines "⚠ not sent" the next time it opens (plain lines with Restore draft; the text of an encrypted line is never stored). If the IRC connection drops before all parts went out, or the server reports that it could not send them, the message is marked "⚠ not sent" with Restore draft; a "No such nick" while it was going out marks it "⚠ delivery unconfirmed".
- **Size limit for one encrypted message:** 64 IRC lines — about 12 KB of text with a long nick and channel name before CryptIRC knows your address, up to about 20 KB once it does (0.5.48 allowed about 30 KB in up to 999 tiny lines). A longer message is not sent; the note says how much fits here, and your text stays in the input box (use a paste for long text). Syncing history to another device still opens messages of up to about 9 KB.
- **Lines sized to your real address.** CryptIRC learns the `user@host` the IRC server shows for you (from your own join, echoed messages, host changes, or a quick WHO of yourself) and uses it to fill each line, instead of always reserving room for the longest possible address. Until it is known (right after connecting, and after a reconnect), it uses the safe worst case.
- **Incomplete messages are said to be incomplete.** If the IRC network drops some lines of a long message, you see "Incomplete encrypted message (2 of 3 parts arrived)" — never part of the text as if it were the whole.
- **Older versions:** CryptIRC 0.5.48 and older cannot read the compact format. Your CryptIRC learns, from each contact's and each shared-key channel member's own encrypted long messages, whether they run an older version, and then sends long messages to that contact (or in that channel) in the older format they can read (more IRC lines, slower to send; you are told once). Only messages that open with the contact's keys count, so nobody can switch two up-to-date users to the older format. The first long message of a new encrypted chat with a contact whose version is not known yet goes (with its key exchange) in the older format, so it is readable and sets the chat up on 0.5.47/0.5.48 too. Until an older version is noticed, a long message is sent compactly and you are told once that people on 0.5.48 or older see it as unreadable lines: in a private chat one "🔐 [invalid encrypted message — ignored]" line per IRC line; in a shared-key channel one "🔐 Shared-key message could not be opened" line per IRC line and a "the shared key is missing or out of date" hint — the key is fine, and they must **not** follow its advice to turn encryption off (`/encrypt off`); they should update. No part of the text is shown, and later messages still open. Short messages (one line) are unchanged and are read by every version, and this version still reads long messages from older ones. Ask the people you talk to to update their CryptIRC (0.5.49 or later).
- **New encrypted chats start sooner.** The key exchange that goes with the first message of a new encrypted private chat (the post-quantum PQXDH offer) took 7 IRC lines (about 3 KB); between two CryptIRC 0.5.49 it now takes 5 lines (about 2 KB). Nothing about the encryption changes: the same keys, the same post-quantum ML-KEM-768 part, the same signatures and the same checks — it is only packed tighter (no field names, the public keys in compressed form, one copy instead of base64 inside base64). Your CryptIRC asks for the other person's keys with a flag saying it reads the compact format, and their CryptIRC 0.5.49 says the same in its answer; only then is the compact form used. CryptIRC 0.5.47 and 0.5.48 ignore the flag and get, and send, exactly what they did before. Measured live, from pressing Send on the first message to the other person reading it: 34 s → 20 s on UnrealIRCd, 38 s → 26 s on DALnet/Bahamut (key exchange 3031 → 2001 bytes).
- **You see how far encryption setup is.** While a new encrypted chat is being set up, the composer shows "🔐 Setting up encryption… ~N s" with a bar that fills as the other person's keys arrive and then as the key exchange goes out (from what your CryptIRC server reports, not a guess), then "Encrypted ✓". It appears only when setup takes more than about 1.5 seconds, only in that chat, fits a phone screen, and is read out by screen readers at its start and end. If setup fails or times out it disappears at once and the chat says why, as before.
- **PM protection now also hides you from strangers' encryption requests.** With PM protection on, your CryptIRC no longer answers an encryption key request from someone PM protection treats as a stranger (not on your allow list): no keys, no "busy" or "encryption off" answer, nothing at all, so to them you look like an ordinary IRC user. The request never counts as their one allowed first message. People on your allow list, contacts you already have an encrypted chat with, and people you wrote to are answered as before. When you start encryption yourself (`/encrypt on <nick>`) with protection on, that person is put on your allow list (you are told; `/pmremove <nick>` undoes it), so their answer and replies reach you. The person asking is told "<nick> didn't answer the encryption request: they may not use CryptIRC…", their message is held and their draft kept, never sent unencrypted. With PM protection off nothing changes.
- **Shared-key channel history stays readable.** A shared-key message you had already seen (or sent) was hidden as "already received on this device" the next time the page reloaded or the server restarted, and after an hour as too old. Your browser now remembers each logged message it has shown (its server log id, logged time and exact ciphertext, as a digest; with a per-conversation quota), so the same history row opens again; a copy of a message under another log id or with another logged time is still refused, and so is a message whose logged time is far from the time sealed in it.

## v0.5.48 (December 2026)

- **One notification per message.** A long encrypted message travels as several IRC lines; each line used to send its own "🔒 Encrypted message" notification (one long message could ring 20+ times). Now only the first piece notifies, encrypted reactions and encryption setup lines never notify, and quick messages from the same person in the same chat are combined.
- **Private-message protection and notifications agree.** Someone your PM protection is holding back no longer triggers notifications for the messages your app drops, and their first message now arrives whole instead of only its first line.
- **Closed private chats stay closed.** Closing a chat on a phone and closing the app right away could bring the chat back on the next start (on every device). The change is now saved to the server at once and sent again until the server confirms it.
- **No second Send after reloading.** The first message after the page loads, sent while CryptIRC was still checking the saved encrypted session, was held until you pressed Send again. It now goes out by itself once the check finishes (never unencrypted).
- **Long encrypted messages stay together** when someone else's line arrives between their pieces.

## v0.5.47 (December 2026)

Security release, and CryptIRC no longer needs any IRC server module: encryption between CryptIRC servers and message reactions now work on any IRC network (tested on UnrealIRCd, InspIRCd and Ergo). Includes every finding of an independent DeepSeek audit of the end-to-end encryption, a reported way for a server to switch encrypted chats to plain text, and two independent reviews of this release.

- **Encrypted private chats work on any IRC network, with no module.** Encryption stays off by default. To encrypt a chat with someone on another CryptIRC server, run `/encrypt on <nick>` (or use the lock in the chat): CryptIRC exchanges keys with their CryptIRC through hidden CTCP messages. Nobody is ever probed by itself, so people without CryptIRC never see anything. If they use CryptIRC with encryption off, they get one "wants to encrypt this chat — Turn on / Not now" prompt; if they don't use CryptIRC, you are told, and nothing is sent unencrypted behind your back. Accounts on the same CryptIRC server encrypt automatically as before. The account setting "Encrypt private messages" now means: accept encryption requests automatically.
- **Reactions work on any IRC network, with no module.** A reaction is sent as a normal line other IRC users can read (`* gh0st hearted bob's "pizza tonight?"`, and `* gh0st took back ❤️ from bob's "…"`); CryptIRC recognises it and shows the reaction on the right message instead of the line. Every emoji works on every server. In encrypted chats reactions are sent encrypted.
- **Older CryptIRC versions:** they can't start encrypted chats with this version across servers (they relied on the module), and they show new encrypted reactions as an odd line. Update every CryptIRC server you run together. Plain chats, plain reactions (shown as the line) and shared-key channels keep working between versions.
- **A server can no longer turn your encrypted private chats into plain text.** Your encryption choices are stored sealed with your own keys, so a forged "they keep encryption off" is ignored for chats you encrypted. If a contact really turns encryption off, CryptIRC asks you before anything is sent unencrypted; `/encrypt peer-off <nick>` confirms it. Old open tabs can't create permanent "send unencrypted" marks, and a locked device's outdated "encryption off" can't be used against you.
- **Long encrypted messages:** the pieces of a long message are numbered and sealed together, so nobody in the middle can cut, reorder or swap them. A piece that arrives alone shows "part 1 of 2". Older CryptIRC can't read long messages from this version, and long messages from older versions show as separate lines.
- **Encrypted chats show more:** the safety phrase appears in the "now encrypted" line, and you are told when a chat has no post-quantum protection, when a contact's one-time key was missing, or when a message went out without encryption.
- **Shared-key channels:** a new or cleared browser holds sending in an encrypted channel until a member's live message opens with that key, or you press **Send anyway** once (it stops a server from handing you an old key on its own; it can't stop a removed member who works with the server, so rotate or re-share the key for that). New keys are tied to the connection they are added on; `/encrypt scope #channel` ties an older key to one connection.
- **Replayed key exchanges are refused:** new chat setups carry a signed date and anything older than 30 days is refused, as are setups already used before, also during a simultaneous start and across reconnects. Shared channel keys can't be rolled back on devices that already know a newer one; replay receipts have per-sender quotas.
- **Clear text in encrypted chats:** lookups (`/gif`, `/w`, `/wiki` and similar) ask before your search goes to an outside service. In encrypted channels a topic with text and `/setname` ask first, and kick, part and quit reasons are not sent. `/away` with a message asks first when people in your encrypted chats would see it.
- **Remembered browsers:** "remember encryption" now needs your recovery code once, and forgetting a browser is enforced by the server, so a forgotten browser can't open its saved key again even with developer tools. Browsers that remember encryption today ask for the recovery code once after this update. `/encrypt devices` lists them.
- **Vault:** accounts still on the old keyring upgrade with their recovery code at the next unlock. Accounts that shared the old vault master key get their own key at the next unlock (slower once, crash-safe, keeps a backup until it finishes). Vault records are bound to their slot. Unlocking over plain `http://` asks once per browser. Installers never roll back automatically below 0.5.31 once data was converted.
- **Key requests from other CryptIRC servers** are budgeted per requester, with a larger cap per host, and can't lock you out, drain your one-time keys or use up your own new-chat allowance on the IRC server. Restarting an encrypted chat with a contact works right away, and people who share one CryptIRC server no longer block each other's key requests.
- **A busy browser no longer loses encrypted chat setup.** The server used to drop, without a word, anything a browser sent beyond 40 commands a second; setting up an encrypted chat sometimes lost the first line of its key exchange, and the first message never opened. Such commands now wait a moment instead. If a contact's key exchange ever stays incomplete, CryptIRC says the chat needs a restart and sends them the fixed "restart" steps.

## v0.5.46 (December 2026)

Security release: a full multi-model audit of CryptIRC's encryption, server, IRC core, terminal app and installers, with every fix tested on a private IRC testnet.

- **Post-quantum encryption for new chats.** Private chats now start with PQXDH (Signal's post-quantum key agreement, ML-KEM-768 plus X3DH) when both sides support it. Older apps and CryptIRC servers without it keep working with classic X3DH, and you are warned if a server quietly strips the post-quantum part.
- **Encrypted chats follow nick changes.** When a contact goes from bob to bob|away and back, the chat keeps the same encryption instead of breaking, but only when the nick change is proven (the IRC server announced it, or the message opens with that chat's keys). A different person who takes the nick is treated as a stranger.
- **First message to someone with encryption on.** If their key hasn't arrived yet (slow or linked IRC servers), CryptIRC holds the message and asks you instead of sending it in plain text. People without CryptIRC still get your message normally, at most 4 seconds later, and right away on IRC servers without the encryption module.
- **Fixed encryption leaks and tricks:** a malicious server could no longer make your app resend messages you received, claim another account's keys to switch your verified chats to plain text, forge lock icons, or misattribute messages through nick tricks. A draft typed in an encrypted chat is no longer sent in plain text to another chat when you switch, and recalling a hidden line from your input history (a channel key, oper or NickServ password) no longer sends the dots in its place.
- **Phones:** unlocking encryption survives storage hiccups and reconnects after the app comes back from the background. With the app's device lock on, push notifications show no message text until you unlock.
- **Typing indicator:** "is typing" goes to the chat you are typing in, and stops when you switch chats or send.
- **Fonts are now served by your CryptIRC server.** The built-in fonts (DM Sans, JetBrains Mono, Syne) no longer load from Google on every page; Google Fonts is only contacted if you choose one of its other fonts.
- **Password reset:** asking for a reset link again within 5 minutes no longer cancels the link you were already sent.
- **Vault:** if the server's vault salt file is missing, the unlock prompt says so instead of "Incorrect passphrase", and the salt is never silently replaced. Vault files are stored owner-only.
- **IRC core:** steadier reconnects and replays after the web service restarts (no lost or duplicated lines), negative CAP answers honoured, any line from the server counts as alive, and InspIRCd's `!` status prefix understood.
- **Server hardening:** limits against floods of uploads, avatars, link previews, log requests and push lookups; passkey logins no longer scan every account; key requests from other IRC servers share a small daily budget, so they can't use up someone's one-time keys.
- **MCP:** `irc_network add` returns the new network's id, and `irc_network connect` says when the connection waits for the vault to be unlocked.
- **Terminal app:** a vault passphrase retyped while unlocking never reaches the channel, `HTTP://` server addresses are warned about in any letter case, invisible characters in names are shown, and scrolled-up history stays put when new lines arrive.
- **Installers:** the firewall rule that opens the web ports is placed after your ban rules, so banned addresses stay banned.

## v0.5.45 (December 2026)

- Sharing files and pastes in unencrypted chats works again right after the app reconnects. On a device that hadn't unlocked encryption (for example a phone that came back from the background), uploads in a plain channel were refused with "This server does not support end-to-end encrypted file uploads" until you sent a text message. CryptIRC now checks whether the chat is encrypted on the spot, waits a moment if it is still checking, and only refuses chats that really are encrypted, with a message that says why.

## v0.5.44 (December 2026)

- **Encryption between two people now just works when both have it on, and never bothers anyone who keeps it off.** A private chat is encrypted automatically only when both people have encryption on (or both encrypted that chat on purpose); otherwise it is ordinary IRC in both directions. The server keeps track of who accepts encryption, so this also works on a device that hasn't unlocked encryption, across linked IRC servers, and between different CryptIRC servers.
- If someone turns encryption off while you still had an encrypted chat with them, your next message is stopped before it goes out and sent again normally by itself (on another CryptIRC server, their CryptIRC tells yours to switch). You see one short line explaining why; they see nothing about encryption. When they turn it back on, their next encrypted message switches you back automatically.
- No more "accept this identity?" dialog for new contacts: like Signal, a new contact's identity is trusted on first use and you get one line saying the chat is encrypted. You are still warned if someone's identity changes later. To confirm each new contact yourself on a device: `/encrypt confirm-new on`.
- Turning encryption on or off is now confirmed by the server and sent again after a dropped connection (a switch could look on while the account stayed off).
- **Next steps for encryption problems.** When something goes wrong in a chat that is encrypted (a message can't be sent or opened, someone's identity changed, a chat encrypted on purpose with someone who has encryption off, an out-of-date CryptIRC, a missing shared channel key), a pop-up explains it in plain words and lists **what you do** and **what they do**, each with the exact command; yours have **Run** and **Copy**, and steps that change trust or turn encryption off ask first. It pops up once per problem per chat (again after a day); the chat keeps a **How to fix** button. When the other person has to act, they get their steps automatically as a short fixed notice (at most every 6 hours; never keys or codes; never to channels).
- **SASL on InspIRCd:** when the network's services never answered the login (for example services down or their SASL module missing), InspIRCd closes the connection after 20 seconds and CryptIRC kept reconnecting forever with only "server keeps closing the connection". That now counts as a SASL failure: after three tries it stops and says the network's SASL service may be down. When services are split and the server stops offering SASL, CryptIRC no longer tells you to check your password.

## v0.5.43 (December 2026)

- Encryption for private messages is now opt-in. On your first login after this update CryptIRC asks once, “Encrypt your private messages?” — **Keep it off** or **Turn on encryption**. Closing or ignoring the question counts as off, and it is not asked again.
- With it off, private messages work like normal IRC: no vault passphrase, recovery code or “Unlock encrypted chats to send” just to chat, and no setup banners. Chats that were encrypted before go back to normal messages (their saved sessions are kept). Other people's CryptIRC sends to you unencrypted too, because the server no longer hands out your encryption keys.
- Turn it on any time with the new **Encrypt private messages** switch at the top of Encryption settings or `/encrypt enable` (`/encrypt disable` turns it off). To encrypt one chat only, use `/encrypt on <nick>`: that chat stays encrypted even with the account setting off. Shared-key channel encryption is unchanged.
- Desktop: double-click a message to open its menu (react, reply, copy, mention, private message) right where you clicked, the same menu as ⋯ and right-click. Double-tap on phones still gives your quick reaction, and the “Double-tap a message to 👍” line now shows only on touch screens.

## v0.5.42 (December 2026)

- iPhone: the haptic tick for opening a message's menu now comes when you lift your finger after the hold. iOS gives websites and home-screen apps no vibration, and Safari's haptic tick (iOS 18 or later) only works in direct response to a touch, so it could not fire while the finger was still down. Android still buzzes the moment the menu opens.

## v0.5.41 (December 2026)

- The message menu now works like Discord's. On phones, holding a message slides up a sheet from the bottom (drag its handle down, tap the dimmed chat or press Back to close it); with a mouse, right-click or ⋯ opens the same menu as a small panel beside the message, which moves with the message as the chat scrolls. Nothing in the chat moves when it opens.
- At the top, a row of quick reactions: the five you use most (👍 ❤️ 😂 👎 🖕 until you have favourites, and only ones the chat can carry), then a smiley button that opens the full emoji list. Tapping a quick reaction you already gave takes it back. Below: “Double-tap a message to 👍 Edit”.
- Then the actions: Reply, Mention (puts “nick: ” in the message box) and Private Message (in channels, for other people's messages), and Copy Text and Copy Nick.
- Who reacted moved to a Reactions item (shown when a message has reactions, with a summary like “👍 3 ❤️ 1”). It opens a sheet with a tab per emoji and the people who gave it, “You” first; it updates live.
- The emoji button is there in every chat. Where the IRC server only accepts its fixed reactions, React once lists just those (Set double-tap still lists every emoji).

## v0.5.40 (December 2026)

- The emoji list always opens on React once, including from “Double-tap · Edit”; flip the switch to Set double-tap to change what double-tap gives.
- Holding a message gives a short buzz when its menu opens, like Discord. Android phones vibrate; on iPhone (Safari on iOS 18 or later, where websites can't use vibration) CryptIRC gives the system haptic tick instead.

## v0.5.39 (December 2026)

- One emoji list for both: the picker now has a “React once | Set double-tap” switch at the top. ➕ More emoji opens on React once and Double-tap · Edit opens on Set double-tap; flip it to react to the message with any emoji just this once, or to make it your double-tap reaction. The switch shows where the chat can carry any emoji (encrypted chats, and IRC servers with reactions module 1.2.0).
- The message menu's ➕ More button now reads “➕ More emoji”.

## v0.5.38 (December 2026)

- Message menu, like Discord: on phones, hold a message for half a second to open Reply / reactions / Copy (a quick tap or a scroll no longer opens it; holding never starts a text selection, and lifting the finger never presses a button or closes the menu that just opened). With a mouse, right-click a message or use the ⋯ button that appears when hovering it. Enter still opens it from the keyboard.
- Double-tap a message (double-click with a mouse) to react: 👍 unless you choose another (below). It only ever adds the reaction; take it back by tapping your chip or from the menu.
- Reactions now sync across your devices: a Like on your phone shows on your computer, and reactions people gave while a device was closed show when it opens the chat. The web server keeps each conversation's reactions in an encrypted file next to its logs (deleted with the conversation) and sends them with the chat's history; a device catching up gets only what is new. Before, reactions lived only in each browser and a device saw only what happened while it was open. (Ordinary channels and private messages; encrypted chats keep their reactions on each device for now.)
- A long encrypted message no longer splits in two when a status line (a high-latency notice, a join or quit) arrives between its pieces: it shows as one message with that line below it.
- After an update, CryptIRC re-reads each IRC server's capabilities once per connection, so new server features (like the emoji reactions below) work without reconnecting.
- See who reacted: tap or click a message and its menu lists who reacted with each emoji, for example “👍 You, bob” and “❤️ alice”. Before, names only showed when hovering over a reaction with a mouse, so phones could not see them. The list updates while the menu is open.
- ➕ More reactions, like Discord: the message menu has a ➕ More button that opens an emoji picker with every standard emoji (Unicode 14.0, about 1,850), searchable by name ("unicorn", "fire", "party"), by category, with Frequently Used and a skin-tone choice. Choosing an emoji you already gave takes it back. The picker data (54 KB) loads the first time it opens. In encrypted chats it works everywhere; in ordinary channels and private messages it appears where the IRC server's reactions module accepts any single emoji (module 1.2.0 advertises `cryptirc.com/reactions-any`). A message shows at most 20 different emoji. People on other IRC clients read “* gh0st reacted 🦄 to "…"”; older CryptIRC versions show that line instead of the reaction. On Android, Back closes the picker.
- Choose what double-tap gives: the message menu ends with “Double-tap 👍 · Edit”; Edit opens the picker. The choice is saved to your account. Where a chat can't carry the chosen emoji, double-tap gives 👍.
- 🖕 Middle finger is a new reaction in the message menu (after Haha). Like 👎, CryptIRC offers it only where the IRC server says it accepts it: the CryptIRC reactions module 1.2.0 advertises `cryptirc.com/reactions-middle-finger`; servers with an older module never see it. People on other IRC clients read “* gh0st reacted 🖕 to "…"”. CryptIRC versions before this one show that line instead of the reaction.
- Android: tapping the message bar now always brings up the keyboard. The text box is shorter than the bar drawn around it, and a tap on the bar's edge (Chrome even handed a tap on its top edge to the chat above) focused nothing, so no keyboard appeared. A tap anywhere on the bar outside its buttons now puts the cursor in the box.
- Reacting to a message with a link or image no longer makes other IRC clients show that image or link preview a second time: the “* gh0st liked "…"” line people without CryptIRC read leaves links out (a message that is only a link reads “liked "[link]"”).

## v0.5.37 (December 2026)

- Copy a message: tap or click a message and choose 📋 Copy (next to Reply, Like, Heart…). It copies the message text without IRC formatting codes; a long encrypted message that arrived in pieces is copied whole.
- Print a conversation: ⋮ (top right) → 🖨 Print conversation, in channels and private chats. CryptIRC first loads the conversation's older history (up to the 2,000 messages it keeps per conversation), then prints a clean transcript with dates, times and nicks. An encrypted conversation prints its decrypted messages, with a note saying so.

## v0.5.36 (December 2026)

- A long link (or any long message) sent in an encrypted chat — Signal private messages and encrypted channels — now shows as one message with one working link. Long encrypted messages still travel as several IRC lines, each encrypted on its own; every line but the last now carries an invisible “continues” marker, and CryptIRC shows the lines as one message, live and in history. Splits at a space keep the space, so the joined text is exactly what was sent. CryptIRC versions before this one show the lines separately, as before.

## v0.5.35 (December 2026)

- Reacting to an older message (one with no stored IRC message ID) now shows a normal reaction chip for everyone on CryptIRC, you included, instead of a “* gh0st liked …” line. CryptIRC finds the message by its sender and text (every CryptIRC client derives the same reference, shaped like an IRC message ID so servers relay it). People on other IRC clients still read the line. Removing it takes the chip away everywhere and sends no words.
- Chips on older messages survive reloads, like any other reaction.
- Opening a message's menu while reading the newest messages keeps the chat at the bottom, so the menu no longer pushes the newest messages under the input bar or the “Install CryptIRC” banner (where a tap could not reach them).

## v0.5.34 (December 2026)

- People without CryptIRC now see your reactions in words: adding a Like, Heart, Dislike or Haha also sends a /me line such as “* gh0st hearted "blah"” (never for encrypted chats, never for removals). CryptIRC users see the reaction itself; their CryptIRC hides the duplicate line by pairing it with the reaction it follows, which also works on servers that strip reaction tags from messages.
- Older messages that have no stored IRC message ID (received before v0.5.33) offer Like, Heart, Dislike and Haha again: the reaction is sent as the readable line, which everyone sees, including you.
- The “Install CryptIRC” banner on phones no longer covers the newest messages: the chat makes room for it, so those messages can still be tapped to react or reply while it shows.
- Safari on iPhone no longer raises an error about notifications after connecting.

## v0.5.33 (December 2026)

- Reactions on messages loaded from history: Like, Heart and the other reactions are offered again after a page reload, a reconnect or a server restart, for other people's messages and your own. The server keeps each logged message's IRC message ID in an encrypted per-conversation file next to its logs (removed with them) and restores it when history is shown.
- Tapping a message while another message's menu was open above it no longer loses the tap (the open menu used to close early and shift the tapped message away).
- A reaction tapped while a chat is still checking its encryption settings (right after opening it) now waits for the check instead of being refused with "React to messages in the current encryption mode."
- Reactions have their own limit of 30 a minute instead of sharing the 10-a-minute sign-in limit.

## v0.5.32 (December 2026)

- Fix your own nick change not reaching the server-side session on UnrealIRCd networks: since v0.5.8 a `/nick` left the old nick in place for avatars, highlights, push notifications, bot owner checks and KeepNick until the next reconnect.
- Saved channels now join on networks that delay JOIN for new connections (UnrealIRCd restrict-commands): the refused join is retried once the server's delay has passed.
- IRC core: reconnect backoff resets after a stable session, nick-collision retries fit short NICKLEN limits, the rejoin after connecting is batched, a post-login `CAP LS` no longer re-runs SASL, and IPv6/IPv4 addresses are tried alternately.
- Bots: AI replies in private messages are limited per sender, other people's requests no longer see your other channels or a WHOIS channel list, channel topics no longer reach `/aido` prompts, bot output is paced and capped against flood kills, `/ignore` applies to bots, and AI errors are shown only to you.
- Uploads: deleting with an empty name no longer clears unfinished uploads (quota bypass); metadata is stripped from more photo and audio/video formats, with cover art and chapters removed; public files are cached privately and briefly; stalled downloads release their slot.
- Link previews: bounded HTML entity decoding and whitelist checks before DNS. Web push endpoints must use port 443.
- Security: the rate limiter keeps account and per-IP limits separate so address churn cannot reset them; `CPRIVMSG`, `CNOTICE` and `SQUERY` are covered by the encrypted-conversation guard.
- Chat: split-pane rows use their own conversation for highlights and prefixes; mIRC formatting supports the 99-colour palette, hex colours, strikethrough and monospace; plaintext in a shared-key channel is flagged; a Signal session survives long message gaps and suggests a restart when it cannot.
- Desktop: external link opens and downloads are rate-limited, foreign redirects are blocked, and the unused updater dependency was removed. Installer re-runs keep the self-signed key, backups keep the last pre-upgrade archive, and the web service no longer latches into a failed state.
- Tests: the testnet harnesses accept `IRC_HOST`, bundle the app as the server does and follow the 0.5.27–0.5.31 encryption behaviour.

## v0.5.31 (December 2026)

- Desktop (Electron 44.10.1): packaged Linux builds refuse to start with the Chromium sandbox disabled, and the AppImage no longer requests a sandbox bypass.
- Desktop: a damaged or newer-format certificate pin file is never overwritten; CryptIRC shows a recovery page instead of connecting, and re-reads pins after every trust dialog so a stale decision cannot be saved.
- Desktop: window size and position are saved on quit and on Windows shutdown. A failed save warns once, and a cancelled Windows shutdown keeps close-to-tray working.
- Guard encrypted conversation sends across composer, device and stored-policy changes, preserving held drafts until the active protection state is authenticated.
- Default encryption recovery to memory-only, with an explicit per-browser remember option and continuity checks for older saved keys.
- Add a dual-reader vault storage bridge: preserve legacy writes by default and require explicit opt-in to typed v1 writes. Keep typed records typed across bridge rollback.
- Restrict authenticated IRC dials and reconnects to vetted public addresses. Adoption requires the separately authorized IRC core update; web-only upgrades retain the existing core behavior.
- Improve legacy encrypted-chat compatibility, private theme-color resolution, and regression coverage.
- Refuse duplicate web startup before migrations, cache cleanup or IRC-core attachment: metadata/help commands are storage-free, the HTTP listener is reserved early, and a lifetime data-directory lock excludes cooperating same-store processes even on different ports. Older binaries do not take this lock; this does not make legacy binary probes safe or change the IRC core.
- Durably admit every first display of shared-key plaintext, including server replay, fetched history and messages that arrived while locked or before their key. A client refusal (outside the time window, replay-protection storage unavailable or full, already received, older format) is held in memory on the retained row: it survives lock, unlock and refetch of that retained row, but it is not stored. After a reload, history trim or saved-window change, a new copy still requires fresh durable admission; a storage, capacity or future-timestamp refusal may then be admitted only if eligibility and storage pass at that time. Reloading never reads a message from history without that admission. Refused messages can be viewed only with an explicit per-message action and are labelled “freshness not verified”. Your own sends (including multi-recipient and split sends) and messages already shown in this tab reopen after unlock without a new receipt, but only under the same account, key and conversation. A first display always uses the current network and conversation, never history labels. Locking hides encrypted messages in open conversations and saved history windows, including your own sends and private notices or overflow messages shown outside their conversation, and clears search results. An encrypted message cached without its ciphertext is hidden on lock and cannot be reopened on this device. Lock does not erase other local copies, such as Notices entries or the blocked-message list.

## v0.5.30 (November 2026)

- Add shared pacing, fair admission limits and privacy-preserving counters for Guest Chat. Track server-assigned nicknames and allow an isolated HTTPS attachment host.
- Keep guest paths out of the supplied reverse-proxy access-log configurations and reject ambiguous visitor-address headers.
- Clear stale network opt-outs when rotating legacy shared keys. Validate encrypted wire framing at the send guard and bound the wait for the IRC connection lock.
- Retire private one-time prekeys after an authenticated receive is saved, retrying after reconnect until confirmed. Distinguish older fingerprint upgrades from identity changes without accepting keys automatically.

## v0.5.29 (November 2026)

- Add optional accountless Guest Chat on one administrator-configured IRC network. Guest sessions end when the app closes, an administrator disables access, or the guest or upstream connection times out.
- Keep guest uploads off by default. When enabled, enforce per-address upload limits, require an IRC server echo before publishing the link, and cap downloads. Guest attachments are stored only in memory.
- Support optional WEBIRC forwarding with an explicitly trusted forwarding header and verified TLS. Never report the loopback or proxy address as the visitor.
- Preserve guest disables across restart with a separate deny marker when the main settings file cannot be updated. Give guest attachment downloads their own rate limiter, separate from login.

## v0.5.28 (November 2026)

- Apply one protection policy to browser and MCP sends to encrypted chats. The server now also blocks TAGMSG (typing notices, silently) and CTCP with text. From the browser, encrypted messages, Signal setup and payload-free CTCP VERSION, TIME, CLIENTINFO, SOURCE and PING requests still go through. NAMES, WHO, MODE and other IRC commands are unchanged, and reactions keep their own encrypted and plain rules.
- Check plaintext sends and plain reactions under the account's encryption lock and hold it until IRC has the line, so protection added at the same moment by another tab, device or MCP always applies.
- Pin new contacts with a versioned fingerprint over both validated identity keys, shown as `v2:` followed by 16 groups of hex digits. Contacts pinned by earlier releases keep their pins with no migration or new prompt. `/encrypt fingerprint` and `/encrypt verify` also show the earlier form so you can compare with older clients. Contacts pinned before both identity keys were covered show a key-change confirmation once. An open tab running an earlier release treats a contact first pinned in this release as changed until it reloads. `/encrypt trust` now requires a session with both identity keys.
- Turn a shared key off for one network only after the opt-out is saved. If saving or removing a key fails, the channel stays protected. Re-enabling clears the opt-out in any letter case.
- Refuse encrypted-message and Signal setup lines from MCP, so every MCP message goes through the protection check before IRC gets it.
- Remove user-supplied client tags from lines that can reach an encrypted chat without a target check: encrypted messages, Signal setup, and payload-free CTCP requests.
- Allow turning a shared key off for one network even when the channel-key storage limit is reached. Opt-out records may use a small, fixed reserve beyond the limit.
- Report when a stale network opt-out cannot be cleared after a key is saved, and clear it before removing a scoped key outright. If clearing fails, nothing is removed.
- `/encrypt verify` now shows the contact's `v2:` fingerprint when no pin exists. It also shows a safety phrase covering both identity keys of both sides. The earlier DH-key-only phrase and fingerprint still appear, labelled as what earlier releases show.

## v0.5.20 (November 2026)

- Add eight inline reactions in channels and PMs on supported IRC connections. Choose a reaction again to remove it, and keep counts for the current browser session.
- Encrypt the emoji and message reference in protected chats. Confirm reactions via IRC echo and keep delayed echoes attached to the correct message.
- Add fireworks, confetti, balloons, and floating hearts to the active chat. Respect reduced motion and add a Message effects switch in Notifications.
- Start Signal-style encrypted DMs between compatible users on the same CryptIRC instance or through the TwistedNET IRCd bridge. Confirm new fingerprints.
- Scope DM sessions and trust to the IRC connection. Keep the draft and ask for consent before sending a first PM in plaintext when encrypted discovery is unavailable.
- Fix the channel and PM lock action so it opens encrypted chat unlock. Recover from stalled key lookups and offer retry or reload when needed.
- Keep notices after reading them until Clear. Sync read and clear state across tabs and keep stale saves from bringing back cleared notices.
- Add private in-chat latency alerts for the active network, with an adjustable threshold and an off switch. Add private CTCP alerts and separate VERSION and FINGER switches.
- Store /keepnick per network so it can reclaim a nick after reconnects, service restarts, or while the browser is closed. Use /unkeepnick to stop.
- Add 30 original static themes for a total of 257. Improve text and control contrast across the collection, including the encryption dialog.
- Switch Linux installs, updates, and source builds to a lighter build at 2 GiB or less of available memory. Keep manual low-memory and normal build overrides.
- Move the free hosted client and Linux installation steps to the top of the README. Update the installation guide and publish the release notes on CryptIRC News.
- Bump the web and desktop versions to 0.5.20. Verify 381 Arch testnet checks, browser and theme checks, and repeat independent reviews with Claude and agy.

## v0.5.15 (November 2026)

- Peer verification now uses encrypted state alone. The server removes old plaintext trust mirrors, and peers known only through those records prompt for confirmation again.
- Recent key changes trigger a fresh check of which conversations require encryption.
- File downloads require a session cookie or bearer header. Session tokens in links are rejected.
- Invite codes are write-only in the admin UI, HTTP API, and MCP. Use `new_registration_code` to set a code or `clear_registration_code` to clear it.
- Script CSP blocks inline event handlers. Sign-in, offline startup, password reset, and sandboxed HTML pastes retain their controls.

## v0.5.14 (November 2026)

- **Encrypted chat recovery.** A browser-generated recovery code protects E2E keys independently of the vault passphrase. Existing accounts migrate their stored E2E data when they set up the recovery code. CryptIRC blocks plaintext sends to known encrypted targets and shows shared keys in a separate dialog. Server-hosted uploads and pastes are unavailable in encrypted chats.
- **Expanded CryptIRC MCP.** The raw command tool accepts network-specific IRC verbs and IRCv3 message tags. The IRC server continues to enforce channel and operator permissions.
- **Network and account settings.** Read and update saved network settings, including auto-join, reconnect behavior, and quit messages. Network credentials are write-only. The new `cryptirc_settings` tool covers synced preferences, notifications, and bots. Server and link-preview settings require a CryptIRC administrator.
- **Upgrade.** Use **Unlock encrypted chats** or `/encrypt unlock` and save the recovery code for other devices. A web service update is enough. Refresh the tool list in your MCP client or start a new session to discover the updated tools.

## v0.5.13 (November 2026)

- **Chat translation.** Pick a reading language in **Settings → Translation**, then translate messages on demand or automatically as new messages arrive. Each conversation can override the incoming setting. Translations appear alongside the original text.
- **Website and X/Twitter previews.** Translate link-preview titles and descriptions, X post text, quotes and loaded thread entries. The preview links and media still work.
- **Outgoing translation.** Choose a target language per conversation or match a DM peer's latest detected language. Normal composer messages are translated when sent. Failed translations keep the original draft available for retry.
- **Google Cloud and LLM providers.** Enter a Google Cloud Translation Basic key, or use any of the LLM providers listed in Bots, including Perplexity and custom OpenAI-compatible endpoints. LLM credentials are encrypted in the vault and shared between Translation and Bots. The settings panel can test your provider with a sample phrase.
- **Encrypted conversations.** Automatic translation skips protected chats. Manual translation asks before sending encrypted chat or preview text to a provider.

Upgrade notes
- A web update enables translation support. An IRC core or IRC server restart is unnecessary. Users enable the feature and supply their own credentials.

## v0.5.12 (November 2026)

New
- **CryptIRC MCP.** Connect an external AI client over Streamable HTTP with a revocable token from **Settings → Profile → MCP access**. The ten tools can list IRC networks and channel members, read and search history, send channel messages and DMs, join and part, manage connections, run IRC commands with your regular permissions, and work with appearance settings and your notepad. History and notes require an unlocked vault. End-to-end encrypted conversations stay in CryptIRC.
- **Passkey sign-in.** Add a named passkey under **Settings → Profile → Passkeys**, then use the passkey picker to sign in with your device or a compatible security key. Enrollment confirms your current password. Password sign-in is still available, and the IRC vault uses its own passphrase.
- **Settings search.** Find controls across Profile, Security, Notifications, Networks, Themes, and Bots, plus the admin controls you have access to. Search accepts common typos and aliases. Use the arrow keys and Enter or tap a result to jump to the matching control.

Fixes
- The message composer keeps its size when focused on desktop. Its single-line chat field is marked separately from sign-in fields to reduce password-manager prompts. Desktop Enter, mobile Send, and IME composition keep working.
- Channels and DMs restore the message and scroll position you were reading when you switch back, even after new messages arrive or you load older history. Scrolling to the live tail resumes auto-follow.
- Your avatar stays visible on your own nick with long or colored vhosts. When a verified hostmask changes, other eligible CryptIRC viewers refresh the avatar for the new identity.

Upgrade notes
- The colored-vhost fix includes changes to the IRC core. Installing and starting the updated IRC core reconnects IRC networks once. Subsequent web-only updates can retain those connections.
- Configure the canonical HTTPS URL in `CRYPTIRC_BASE_URL` to enable passkeys and MCP token setup.

## v0.5.11 (November 2026)

Fixes
- Avatars now work right after a web-only update or restart. irc_core remembers what the IRC server announced when the connection registered (capabilities, bouncer signs, CLIENTTAGDENY) and hands it to the web on every attach, so connections no longer stay "unclassified" (no cross-server avatars, CTCP AVATAR unanswered) until they reconnect.
- A server's CLIENTTAGDENY list that is too long to store is now treated as denying all client tags, instead of possibly dropping the avatar denial.
- X preview test: the deadline test no longer fails on fast idle machines.

Upgrade notes
- Restart irc-core once after upgrading from 0.5.10 or older (this reconnects IRC once). After that, web-only updates keep avatars working.

## v0.5.10 (November 2026)

New
- Avatars now work across CryptIRC servers. If you share your avatar ("Share my avatar with people on other CryptIRC servers" — asked when you first upload; off for avatars saved before this version), other people's CryptIRC servers on the same IRC network show it in their nick list, WHOIS and nick menu.
- Instant detection: on networks with IRCv3 message-tags, CryptIRC users see each other's avatars within seconds of joining a channel via an invisible TAGMSG — no messages, clicks or WHOIS. Also announced via a client-only tag on your messages, CTCP AVATAR (KVIrc-compatible, answered only when asked) and IRCv3 draft/metadata-2 where the server supports it. Plain IRC clients see nothing.
- The viewer's own CryptIRC server fetches remote pictures (HTTPS, public addresses only, no redirects, size/rate limited), re-encodes them and serves them same-origin, so viewers' browsers never contact other servers. Remote avatars are bound to the nick's current user@host and dropped on NICK/QUIT/PART/KICK/host change.
- Seeing other people's avatars never depends on your own avatar settings; only "Show other people's avatars" and the admin switch hide them. Remote avatars are not shown on connections through a bouncer (or before a connection is classified).

## v0.5.9 (November 2026)

New
- User avatars: upload a picture in Settings ▸ Profile ▸ Avatar (PNG/JPEG/WebP, max 2 MB; re-encoded server-side to 128/48 px PNG with all metadata removed, original never stored). Other CryptIRC users of the same instance see it in the nick list, WHOIS and the nick menu — only when the server can confirm the nick's current holder is that account on the same IRC server (never by network name; never through a detected bouncer). Owner opt-out, viewer "hide others' avatars", admin on/off switch and per-user removal. See INSTALL.md.
- Rich X/Twitter link previews (off by default; nothing changes until an operator enables a provider): author, text, counts, photos, video/GIF, quotes, optional ThreadReaderApp threads, signed same-origin media fallback. Providers: X guest API (operator-supplied bearer) or the secret-free FixTweet API. Encrypted, DM and unknown conversations never auto-load. Requested and specified by hallucinate. See INSTALL.md and docs/x-preview-verification.md.

Fixes
- Your own "has changed hostname" line is no longer shown in every channel on every reconnect (networks whose services re-apply a vhost); other users' host changes are skipped when the host did not change.
- Replies and reload drafts can no longer land in a different conversation (exact-name rule; replies use the message's own conversation); drafts from the previous build are discarded.
- Pop-out windows stay pop-outs after F5 or a sign-out reload.
- After a web restart, replayed history no longer changes which nick/host the server believes is yours (this also feeds E2E routing, echo suppression and bots); replayed echoes, notices and joins/parts are judged by the nick you had at the time.
- Installers and update.sh hand /opt/cryptirc back to root safely (non-recursive, no symlink following, binaries replaced not chowned, rollback folder kept private) and refuse unsafe layouts with nothing changed; an identical irc_core copy no longer triggers a needless daemon restart.

## v0.5.8 (November 2026) — every fix since the 2026-11-01 audit

- Uploads: move per-user index out of /pub, stream /pub and /files
- Upload chunks: per-user slot cap and body read timeouts
- Pastes: iframe unlock, raw password off the URL, sandbox Markdown, O(1) lookup
- AI bot: ground non-owner channel actions; preview: block NAT64 local-use
- Deps: reqwest 0.12 (rustls 0.23, no h2 0.3), tokio 1.38.2, patch bumps
- auth: fix reset-token takeover, login path traversal, unverified squatting, set_email validation; give admin Disable its own flag
- resetpass.sh/makeadmin.sh: recognise admin-disabled accounts instead of un-banning them
- admin panel: show disabled accounts as Disabled with an Enable login button
- TUI: sanitise all server text before it reaches the terminal; fix vault-prompt paste and the stall detector
- logs: fix load-older paging holes, NAME_MAX targets, removed-network history
- ws: bound WS frames, canonical network ids, atomic saves, log hygiene
- Electron: Electron 44.10.1 (GHSA-jr5w-w6x2-84p9), lock setup/retry IPC to our own pages, fix nav state, redirects, crash loop, LAN cert check
- purge_account: Drop the deleted user's irc-core sessions and remove bot residue
- admin delete: canonicalise the target before the "Cannot delete yourself" check
- admin settings: honour CRYPTIRC_REGISTRATION / CRYPTIRC_REG_CODE unless the admin set them
- reset / verify pages: use the configured base path instead of a hard-coded /cryptirc
- auth routes: run Argon2 off the async workers behind a process-wide cap
- client IP: trust forwarding headers only from a trusted proxy, key IPv6 per /64
- E2E server: client-held keyring, passphrase-proven pepper, legacy-write refusal after migration
- E2E client: client-held key, C2/H5/H6 fixes, reload restore, PSK/glare/case fixes
- index.html: allow pinch-zoom; docs gallery: fix stale 171 theme count
- adduser.sh: no password in sudo's argv, app-equal account rules, symlink-safe create
- resetpass.sh: --, app password policy, clean -g capture, readback guard, --password-stdin
- TUI: reqwest 0.11 -> 0.12 without http2, tokio 1.53.1 -> 1.54.1
- Pets: prune fired timer ids, stop particle leak on disable, click/right-click through pets
- docs: manual install gets irc-core, safe adduser forms, real Rust minimum, port 9001
- Push: honour /ignore and PM Protection server-side; partial settings PUT
- sw.js v12: one cache key for the app shell, tagged click intents, skip pop-outs
- Markdown pastes: point this server's /files/ images at /pub/
- purge_account: never touch a conn_id owned by another account
- client IP: restore X-Real-IP-first precedence, warn when the headers disagree
- Keep TLS certificate verification on for network presets; surface and fix networks that have it off (H2), connect the network Add & Connect created (#7)
- Vault: clear the passphrase field, make auto-lock actually lock, report change-passphrase result (#2 #3 #8)
- Password Safe: honest encryption wording, per-entry merge instead of last-writer-wins (#4 #5)
- Send /np and canned-text commands through E2E like typed messages (#6)
- Fix base-path URLs, firefly resize leak, UTF-8 appearance size, upload-status hide, expiry wording, proto-key maps (#9-#12 #15 #16)
- Split view: follow new messages, adopt the shown channel, allow '/' in names (#14)
- Smart paste: linear-time Markdown classification (#13)
- irc_core: cancel-safe IRC line reader and daemon IRC-side hardening
- irc_core IPC: replay-safe forwarding, byte-capped rings, close deaf clients
- Upload chunks: O(1) in-progress pre-check instead of a records read
- Push settings GET: leave out the client-owned ignore/PM Protection mirror
- app.js (12001-end + small cross-range hooks): prefs budget, ignore everywhere, UI fixes
- client IP: auto mode sends disagreeing X-Real-IP / XFF to one shared bucket
- update.sh: verified swap with automatic rollback, uninterruptible apply window, lock
- Keep chat lines typed during a WebSocket outage and send them once on reconnect
- Upload pump: stop on rejected chunks, back off on transient errors
- Sign-out and account switch: next account inherits no local state
- Notices: show the sender, keep them in open conversations, apply PM protection
- Fix mode-setter parsing, link-preview image, /links swallow, /query echo, pop-out path, dead /seen /note
- E2E server: strict per-network nick resolution, no legacy key after migration
- E2E client: refuse legacy blobs after migration, atomic establish+first decrypt; honest vault caption
- ws: deliver the over-size error before closing; roomier reply queue
- ws: run the DeleteAccount Argon2 check off the async workers, capped
- Notices: services replies keep showing in the active window
- deploy units: drop per-UID LimitNPROC, cap tasks per unit; reference web unit parity
- deploy/Caddyfile: note that admin off breaks reload; redact secrets in the access log
- deploy.sh: NAT-safe bare-IP TLS, verified Caddy apply, safe re-runs, no secret leaks
- deploy-arch.sh: port every deploy.sh fix, plus the Arch-specific ones
- auth: delete_account must not delete another account's logs/certs via a colliding conn_id
- E2E client: fix global-name collisions with app.js, pace E2E WS bursts
- installers: refuse up front on a box not booted with systemd
- irc_core: rejoin keyed channels with keys learned during the session
- web: recover daemon-ended connections, drop ghost sessions, fold-safe keys, quiet NOTICE log
- integration: WS DeleteAccount uses the shared capped run_auth_kdf helper
- integration: surface save/oversize server errors; remove-network confirm mentions history
- Auto-lock locks only this device: no LockVault, no IRC disconnect; server-verified unlock (#3 follow-up)
- integration: drop duplicate _utf8Len (app2 and app3 both added one; identical result)
- E2E client: retry/verify migration, gentler pacing, robust IndexedDB open
- logs: merge same-date case-variant files by id before the limit; optional id paging cursor
- irc_core: CASEMAPPING-aware folding, ordered Attach replay, FIFO emit queue, delivery tracking
- web: IRC state bounds and casing, IPC recovery locking, WS memory/time bounds, credential encryption
- auth: bind reset links to credentials, single-use under the lock, re-check login hash, tighter legacy-ban migration
- uploads/preview: no re-init of completed ids, clear drops staged chunks, legacy-id remove, ASCII-safe tag search
- ai: SSRF-guard custom endpoints (admin opt-in for private), cap bodies, overall deadline, global call cap
- bots: key notes/tells/seen/quotes/AI history by network, safe saves, tell overflow, explicit AI grounding
- http: email change needs the current password, capped paste unlock, host-only preview log, legacy upload budget, CDN warning
- TUI: handle irc_join_ex, honour server routing, buffer-less commands, no empty-target IRC, paging dedup
- Electron: one notification-click path, exact local-page checks, same-server redirects, setup errors, crash-reload vs Change Server
- app.js: keep E2E plaintext out of synced prefs; prefs budget/cadence; push-filter privacy; bot scope; surfaced refusals
- TUI: a user called "status" is a query, never the status buffer
- E2E server: keyring CAS, atomic per-file writes, tiered nick scoping, outdated-client guard
- E2E client: fail closed on unknown state, per-recipient sends, merged state, tab-safe ratchet
- index.html: vault caption no longer claims E2E keys are never readable by the server
- admin scripts: fd-relative record writes, keep concurrent changes, kill old reset links
- update.sh: real data dir, symlink-safe backups, stock-unit check, owner-run git
- installers: keep registration policy, safe Caddy merge, staged binaries with rollback
- docs: secrets in an EnvironmentFile, log redaction, first account, proxy headers
- ipc_client: re-validate re-cased alias sessions; logs: id-less order, status_view; join log gate
- bots: AI channel actions are structurally read-only; state changes only via owner /aido
- ws: cap the size-scaled send timeout at 300 s
- irc: adopt a 005 CASEMAPPING only from a daemon that folds the same way
- E2E: review fixes — strict session-moved adoption, late plaintext as encrypted rows, NETWORK= only via registrable domain
- ws: no 'not sent' status notice for typing-indicator TAGMSGs
- app.js: a user whose nick is "status" gets a query window, not the status window
- installers/update.sh: take unit settings only from root-owned sources, validate them
- E2E nick scoping: fail closed on public suffixes the list does not know
- docs: CRYPTIRC_AI_ALLOW_PRIVATE (AI custom-endpoint SSRF opt-in)
- E2E nick scoping: drop DNS-suffix inference; exact host or allowlisted network domain
- app.js: the "status" query alias is a display key only; E2E and the wire use the real nick
- integration: unlock keeps connecting Auto-Reconnect=No networks (setting governs reconnect-after-drop); explicit Disconnect still respected
- tui: keep the key across /cycle, send status_view/before_id with GetLogs, no empty /mode target
- certs: regenerate the client certificate atomically and report its real fingerprint
- logs: byte budgets for history reads and replies; paging stays complete
- ws: vault lock is not an explicit Disconnect; locked-vault dials, KDF permits, network cap, legacy id collisions, Send classification
- e2e: status-nick shims forward every argument to e2e.js
- crypto: bound the Argon2 cost read back from vault.mkey
- e2e server: fail-closed outdated-tab guard, atomic legacy-write rule, identity create-if-absent, safe slot names
- e2e client: resolve other spellings of E2E targets, one identity per account, newer session after reload
- app: input history typed in an E2E conversation stays local after E2E is turned off
- app: send before_id when paging and status_view for the user "status"'s window
- app: search an end-to-end encrypted conversation on this device only
- app: mark a refused /msg to more than 20 recipients "not sent" again
- app: surface the remaining console-only server refusals; quiet lock-race refusals
- auth: bind email change to the verified credential, hold deleted names until purge ends, share the admin-script account lock, fail-safe legacy-ban rule
- uploads: index writes are fallible and never a silent commit; chunked uploads record /pub/ links; file serving admits before opening
- bots: owner keeps read-only channel AI lookups, /aido replies are echoed+logged, capped bot fetches, private lookup admission, safe AI key saves, owner-note migration covers fallback nicks
- paste: hash a protected paste's password on the blocking pool behind the auth-KDF admission
- push/preview/ai: trailing-dot hosts; ignore masks with ?
- e2e client: ISUPPORT may only tighten target resolution; non-blocking identity questions
- ws: re-check a shared legacy network id against the disk before refusing
- e2e client: use an e2e_bundle only as the answer to this page's own recent /encrypt on
- app: the status window no longer sends typed text to the IRC nick "status"
- electron: trust-on-first-use pinning for LAN server certificates, scoped to the configured server
- ws: shared-id destructive ops require a fresh sole-owner check under the config lock
- installers: isolated Python, no symlink-following settings seed, honest exit status
- update.sh: migrate old installs' secrets, parse systemd quoting, safer env files
- admin scripts: script half of the account-lock contract
- sync-version.sh: portable README badge rewrite (no GNU sed 0,/re/ or bare -i)
- docs: nginx log without query strings, private backups, rollback floor, env file, IPv6 Postfix
- electron: close the silent first-pin window after the first load; sanitize certificate text in the trust dialog
- irc_core: bound RawSend and snapshot memory, mark lines delivered only once written, fix SASL/CAP fallback, guard self-NICK/CHGHOST, report the dialed endpoint
- web: casemapping-aware channel-key slots, authoritative membership, enc: secrets, live UpdateNetwork, dialed E2E identity, locked-vault log hold
- auth: account-lock open follows the integrator contract; unusable lock file is a warned degraded mode, never replaced
- admin scripts: never chown a lock file this run did not create
- update.sh: refuse a multi-line or non-path value; check the pre-split path rule before the backup
- deploy/README: rolling the web back below 0.5.8 hides owners' bot notes until rolled forward
- ipc_client: keep ownerless sessions of shared legacy ids alive at attach (reverted an earlier ghost-drop change)
- irc_core: SASL fails closed — stop after 3 failures instead of registering without authentication
- e2e client: key-change warning — no new alert while that peer's is open, at most 5 per peer per 10 min
- web: one 'unlock the vault to reconnect' message after a daemon restart with a locked vault
- tui: test that the network buffer never sends text or actions to a nick called status
- e2e client: a vault lock during an E2E boot is an expected cancel, not an error
- admin: DELETE /admin/user/<name> answers 404 for a name with no account
- ws: never adopt the live session of a shared legacy network id; claim it with a fresh dial
- web: rate-limit the held-log budget warning (one a minute while the process-wide hold is full)
- app: /cycle keeps a +k channel's key
- integration: purge-release socket count reads the server's split bulk rings
- docs: manual bare-IP Caddy (tls internal) vs desktop-app certificate pinning
- web: STATUSMSG lines go to the channel; outgoing chat is split/refused so log+echo equal the wire; strict-rfc1459 key lookup; IRCv3-size inbound lines
- auth: account generations; sessions bound to them; account lock never awaited under a user/email mutex
- bots/push/paste/uploads: deleted accounts' work is dropped, no plaintext bot output to E2E targets, purge-safe push writes, pastes purged, retryable finalize, APNG kept
- bots: fail-closed E2E rule for every AI-written IRC command; tells checked only when pending
- update.sh: no automatic rollback below 0.5.8 once users' data changed; probe any base path
- installers: umask, certificate rollback, full web/daemon rollback, apt argon2, socket parsing
- resetpass.sh: keep legacy bans, drop push subscriptions on reset, no-op exits 0
- INSTALL.md: HSTS line in the unit template; desktop-app certificate note; update exit 4
- irc-core + web: user PARTs stop auto-join rejoins, processed-acks (proc_ack), SendDropped, SASL 001-without-SASL fails closed, deferred membership reconciliation, out-queue byte cap; TUI casemapping-aware /cycle and safe State prune
- bots: refusal notice wording (article carried by the caller)
- server: serialize network-id claims across accounts, vault lock wins over in-flight unlock, bounded log reads, send/join fixes
- sw: activate deletes only CryptIRC's own caches
- web: fail closed without the E2E engine; E2E target resolution everywhere; lock and 005 fixes
- web: persist dialed endpoints (old irc_core + web restart keeps the real E2E network identity); SendDropped only for chat lines, with target
- bots: MODE into an E2E channel only when text-free; NICK/unclassified verbs fail closed for E2E accounts
- server: pass &str to the quarantine owner lookup
- bots: status-mode arguments on an E2E channel must be current members of it
- web: receive-side E2E resolution by the real casemapping; split long plaintext like the server; history id stamping
- auth tests: degraded-mode lock test times only the lock-taking record writes (load flake)
- server: doc comment inside thread_local (test-build warning); reader test at 200 regenerations
- web: hold every line that arrives while the vault is locked, also when a session is attached
- INSTALL.md: desktop-app note split — public IP needs a publicly trusted certificate; pinning advice for LAN addresses only
- auth tests: V3S-1 verifier sequence (session minted after the final delete) as a permanent test
- server: cert reader race test covers every reader path (load_identity, dial-path read_pair, load_info) over 400 regenerations
- bots: legacy owner-note claims only under the owner's configured nicks / account name (V3S-2 (a): no collision-fallback inference)
- web: re-dial networks after a graceful irc-core restart; TUI test for daemon status notices
- web: graceful-restart re-dial also for an old irc_core (its 'connection task ended' notice can overtake 'User requested'); honoured only when the IPC link drops right after
- bots: restore the owner-note collision-fallback rule (integrator decision), keep the V3S-2 (b)/(c) guards
- bots: owner-note fallback rule matches only the daemon's exact nick-retry chain
- web: receive rule honours UTF8MAPPING=rfc8265 (Ergo precis advertises CASEMAPPING=ascii)
- web: after an irc-core crash the re-dialed network is reported connected again
- deploy/cryptirc.service: carry CRYPTIRC_HSTS with the bare-IP/self-signed warning
- update.sh: data floor moved to deploy/data-floor.sh; RuntimeDirectory for a /run socket dir; probes bypass proxies
- installers: honour the 0.5.8 data floor, back up before crossing it; keep a Caddyfile's owner/mode
- deploy/README.md: the installers follow the 0.5.8 data floor too (backup first, exit 4)
- irc: untracked-channel events not logged + per-connection log-target cap; TUI passphrase prompt never yields to chat; SASL never skips CAP; Send decides by the reported state; backoff PART/JOIN applied; ended connections keep undelivered history; socket dir created
- server: handshake re-validation after subscribing, canonical ids before the E2E guard, per-requester OTPK budget, quarantine redial at AttachComplete, paced trust load, network-casemapping E2E nick fold
- e2e: block sends until the keyring reply even before the first boot
- e2e: a lock during an unlock in progress wins
- e2e: do not silently adopt an identity that differs from the state's
- web: send typing notices through wsend
- web: search stays on the device when the E2E engine failed to load
- web/e2e: a refused multi-recipient send sends nothing
- web/e2e: encryption panel and /encrypt resolve names like the send path
- web: network unmute sticks (muted_networks import once per device)
- electron: hand only the address of a mailto: link to the OS
- held logs: account deletion discards them; held lines are bound to the account generation
- bots: linear AI-reply formatting; bot replies fitted to one wire line; E2E re-checked at transmit time
- push: subscribe admission before the endpoint DNS lookup; bounded, deadline-limited resolution
- paste: per-account quota (count + bytes) and the uploads' free-space floor
- auth: persisted session revocation stamp (sessions_valid_after) honoured on every validate path
- irc: hold-aware acknowledgements; log-target budget overflows into *overflow* instead of dropping
- web/e2e: key commands resolve names under the network's real case rules
- resetpass.sh: a reset signs out every existing session (sessions_valid_after)
- irc: log-target budget is keyed by the case-preserving directory name
- resetpass.sh: say "signed out" only when the running server honours the stamp
- installers: name an unknown previous version readably in the data-floor messages
- e2e: a lock while a key command waits cancels it
- irc_core: a /join or /part made while reconnecting or registering takes effect when registered
- auth: a zero session revocation stamp is not written (records without one stay byte-identical)
- web: the user's own sent lines take the hold path
- TUI: /topic, /ban, /unban, /op and a bare /part need a channel buffer
- bots: bot replies are logged through the hold path (held while the vault is locked, written in order at unlock)
- Clear All Data deletes pastes through the store, so the paste quota is freed at once
- deploy/unit-env.sh: update.sh's unit-settings readers, shared with the installers
- installers: symlink-safe staged config writes with restore on failure; deploy lock; real data dir; honest .version
- docs: client IP behind a CDN, nginx certificate bootstrap, honest rollback notes
- server: purge-visible handshake with per-snapshot re-validation, one trust load per socket + trust field limits, X3DH relay only from a registered nick, legacy log dirs never read/deleted through another target's current dir
- bots: a bot reply is logged as the owner's own line (log_own_line)
- irc: held lines survive an explicit Disconnect and a re-lock during the flush
- irc: a channel the server joined us to is not exempt from the log-target budget
- irc_core: PART/JOIN intent is kept for every channel name the web accepts
- TUI: bounded windows and event queue
- e2e: re-sync with the server after every reconnect
- e2e: keep /encrypt on blocking until its setup finished
- e2e: a channel-key reply in flight does not undo a lock
- web: re-check a queued plaintext line's target when the queue drains
- web: a reply quote stays in the conversation it was picked in
- irc: test hook CRYPTIRC_TEST_SLOW_FLUSH_MS for held-line flush races
- installers: drop two variables the rollback no longer reads (ENV_BAK, WEB_UNIT_BAK)
- irc: a held-line flush never outlives a deletion or a clear
- bots: a bot reply to a remote-chosen nick is budgeted like any new conversation
- INSTALL.md: the account scripts run from the checkout (no stray copy of adduser.sh to /opt/cryptirc)
- server: join_channel on an offline network is saved to auto-join (user told); canonical conn_id for E2E fetch/relay + a test over every conn_id variant
- e2e: flag cleartext CTCP-framed text in an E2E DM
- web: each recipient of a multi-target E2E send keeps its own tail pieces
- electron: context-menu and notification clicks check the window still exists
- sw: handle only GETs of the app's page, scripts and static files
- irc: a held line that cannot be written now stays held; one that never can is released
- irc_core: an ended connection is replayed to every web until it expires
- web: no NAMES/WHO/MODE/TOPIC resync for a snapshot of a session that is not up
- ircproto: runs of spaces between the parts of a line are one separator
- TUI: Ctrl+N/P and Alt+Left/Right follow the window list on screen
- auth: revocation cache bound to the account generation; a missing record is never cached
- server: X3DH relay without conn_id resolves sender and recipient on the same network; legacy cutover only from real YYYY-MM-DD day files
- irc: held lines — a re-lock after the flush wait holds the line; held only when queued; shared seqs refcounted
- irc: one log directory per chosen channel; server-time is believed only near the receive time
- irc: a recipient list that leaves no room for the text is refused
- ircproto/irc/irc_core: channel-mode parameters are walked per the server's CHANMODES
- irc_core: every channel name the web accepts is in the SessionSync
- TUI: JOIN, KICK, TOPIC, NAMES, MODE and echo windows go through the window cap
- web: one tracked send path; a reply quote goes out only with its body
- e2e: a DM session bound to a replaced peer identity is not used
- web/e2e: re-check queued ciphertext before it leaves
- web: queued lines held for E2E status say so
- web: a Reply in the split pane is bound to that pane's conversation
- web: decrypt a private notice by its sender before choosing where to show it
- web: cap conversations opened by new nicks; save the query list on change
- e2e: a legacy dh-only pin of the same identity is not a replacement
- web: held-row title also fits a hold during the reconnect re-sync
- deploy/unit-env.sh: wildcard EnvironmentFile=, a live data-dir cross-check, unit quoting
- installers: the installed service's real data dir everywhere; keep a customized irc-core.service; restart a cryptirc an interrupted run stopped
- installers + INSTALL.md: behind a CDN, never a client-written address as the client IP
- deploy/README.md: the daily backup recipe archives the real data directory
- e2e: queued ciphertext is compared by key generation, not key object
- news: one upstream refresh at a time, backoff after a failure, per-account limit
- bots: bounded enforcement queue, generation-bound bot data, scoped public !seen, output bound to its connection
- unit-env.sh: wildcards in an EnvironmentFile= file name only, symlinks resolved; anything else stops the run
- installers: the irc-core unit check no longer ends the run under errexit
- bots: read a bot config and its generation together; bump it when the config is installed
- installers: a web/irc-core socket mismatch says so in the summary and exits 1
- installers: the previous-environment reader follows wildcard EnvironmentFile= entries too
- data-floor.sh: the floor snapshot follows symlinked user directories
- update.sh: hand off to the pulled copy when data-floor.sh or unit-env.sh changed too
- installers: hand the data dir to the service account only where nobody else can swap it
- installers: commit a new self-signed pair together with the config files that use it
- irc: one spelling per chosen channel for good; failed writes held; oversized ciphertext refused
- irc/irc_core: mode parameters per the server's PREFIX and CHANMODES, carried in the SessionSync
- irc: Held is announced when the line is queued, never after a flush may have released it
- web: Clear history of a conversation keeps its held lines when the vault is locked
- TUI: a window's member list grown by live JOINs is bounded
- irc_core/web: tagged JOINs teach their keys; a size-cut snapshot is no proof of a PART
- server: one-time prekeys handed out without a handshake can no longer fill the session quota; a prekey is published only with its private half stored
- e2e: an incoming DM never authenticates with a replaced identity's session
- e2e: /encrypt reset-identity closes the sessions bound to the old identity
- web/e2e: queued ciphertext is held, not dropped, while locked or waiting
- web: a reply that belongs to another conversation sends nothing
- web: PM protection's auto-reply opens no conversation for over-cap nicks
- web: *overflow* takes no conversation slot and is read-only
- e2e: bound the per-nick state unauthenticated senders can create
- web: the server's too-many-recipients refusal marks the row not sent
- e2e: the session-moved take-over accepts a legacy DH-only pin
- bots: bound the quote DB, key AI history by server, report failed sends as not sent
- news: drop expired per-account rate entries once the map is large
- unit-env.sh: read an EnvironmentFile only from a directory only root can change
- installers: check the directory that will hold a missing data dir as it really resolves
- backups: archive what symlinked user directories hold, refuse an archive of links
- web: close and empty the secret panels on every vault lock, not only the device lock
- e2e: bound the X3DH headers held for an expected message
- web: keep the timestamp of an adopted PM allow list / per-network PM settings
- web: queue /msg and /notice lines like typed lines, tied to their rows
- irc_core: a superseded connection task never forwards again
- irc: a chosen channel keeps its log spelling across PART/JOIN
- TUI: renames obey the member-entry bound
- e2e: a stranger flood never evicts a contact's held key-change header
- web: finishing a send clears only the text that was sent
- web: keep PM-protection cooldown marks for the longest cooldown in use
- web: show the server's 'Encrypted message too long for this target' refusal
- backups: follow links only as the service account, never into devices, FIFOs or /proc
- server: a legacy /upload whose body stalls or trickles is cancelled and releases its upload budget
- server: push failures log only the endpoint's origin and a hash; notification writes cannot outlive a resetpass.sh purge
- backups: clean data-dir names in messages; tar writes only into a pipe; root checks the members
- data-floor.sh: names in backup messages keep printable ASCII only
- web: closing the notepad does its pending autosave at once
- bots: auto op/voice queued and bound to its recipient, tells stay in their channel, notes keyed by server and bounded
- irc: tell the bots when a member leaves or changes nick
- bots: key tells and seen records by the dial server too
- update.sh: --prebuilt DIR installs binaries built elsewhere (no git pull, no cargo)
- web+server: offer a reload when the server was redeployed while the page stayed open
- web: the update banner's Reload keeps a detached window detached
- web: the update banner is not squeezed on narrow screens
- build+server: the frontend id covers every embedded static file
- web: the update banner's Reload never drops unsent work silently
- web: a detached window reloading for an update does not say bye
- build+server: hash exactly the static files the server embeds
- web: the update reload keeps Password Safe/notepad changes and the draft
- web: the update reload never brings a split-pane reply back in the wrong conversation
- web: the update reload never loses a notepad change or a draft silently
- web: the update reload never sends an untouched notepad; each question is fresh
- web: notepad text typed before its notes loaded counts as unsaved for the reload
