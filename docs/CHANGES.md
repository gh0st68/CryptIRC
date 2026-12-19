# CryptIRC changelog

## v0.5.55 (December 2026)

### Search

- Search now takes filters: `from:` and `-from:` a nick, `mentions:` a nick, `has:link`, `has:image`, `has:video` or `has:file`, `domain:` a website, `before:`, `after:` and `during:` a date (or a span such as `7d`, `2w`, `3m`), `"exact phrase"` and `-word` to leave a word out. Filters show as chips, and suggestions offer nicks, kinds, chats and dates as you type.
- Search one chat or all chats (`in:#channel`), newest or oldest first, with Messages, Links and Media tabs and a button to load more results. A nick's menu can search their messages, the links they shared, or the pictures and videos they shared.
- Encrypted chats are searched on your device, never on the server. "Search further back on this device" opens and decrypts older history here to search it. In a search across chats, only unencrypted chats are searched on the server.
- Results are messages only, not joins, parts and other events.

### Fixes

- Tab completing a nick in the message box no longer turns on the green keyboard focus outline. The outline shows when Tab moves out of the box.
- iPhone (Home Screen app): no more blank band under the message bar after the keyboard closes. iOS 26 can leave the page short after the keyboard goes; the app now sizes itself to the keyboard only while it is open, and holds its full height when iOS reports it a little short right after.

## v0.5.54 (December 2026)

### Notifications

- On iPhone and iPad, tapping a notification now always opens its chat and message, including a PM tap while a channel is open and the other way round. iOS does not reliably tell an open home-screen app about a tap, so each notification now carries its own link to the message (iOS 18.4 and later).
- Opening that link reloads the app. Text in the message box is kept, encrypted with your account key, and put back in its own chat. With no key set up, nothing is kept and the tap waits as before.
- While a reply, lines brought back with Up, or a window with unsaved changes is open, new notifications get no link, so a tap never reloads that work away.
- Auto-lock now carries across reloads: a reload does not restart the countdown, and if the limit has passed the app locks before the tapped chat opens.

## v0.5.53 (December 2026)

### Notifications

- Tapping a notification now keeps the message you tapped in view while the chat finishes loading. Pictures and link cards loading above it, catch-up after the app wakes, and lines redrawn after decrypting no longer push it off screen (iPhone Safari does not keep it in place by itself). The same applies to jumps from Notices and Search.
- The message stays put for 10 seconds, or until you scroll, send, click or tap Jump to latest. A plain tap on the chat keeps it there.
- A tap still waiting for its message (the app catching up) stops waiting once you send or move on, so the chat is not pulled back up afterwards.

## v0.5.52 (December 2026)

### Guest Chat

- Admin → Guest Chat now keeps a list of up to 10 IRC networks, and guests pick one by name. A network is the TwistedNET preset or a custom server entered by hostname or IP (private, LAN and tailnet addresses allowed), always over verified TLS.
- Each network can share guests' IP addresses with the IRC server through its own WEBIRC password, set in the panel. A saved password is never shown again, is sent only to that network after its certificate is verified, and is removed if the network's server changes. WEBIRC needs the host's CRYPTIRC_REAL_IP_HEADER; the panel says what to set when it is missing.
- Networks can be added, edited or removed while Guest Chat is on. Guests on a network that is removed, or whose server or WEBIRC setting changes, are disconnected with a message.
- The guest page tells visitors when the network they chose receives their IP address.
- A guest page from an older version still open after the update offers Guest Chat only when it can join: the host's own server without WEBIRC. Reload it to see the network list.

## v0.5.51 (December 2026)

Everything the hosted client has gained since 0.5.50.

### Encryption

- "Encrypt private messages" is now "Auto-encrypt private messages", with /encrypt auto on|off (/encrypt enable and disable still work). Turning it off no longer turns off chats that are already encrypted.
- The Encryption panel is organised into This chat, All private chats and This browser, and every button shows the /encrypt command it runs. Encryption is turned on or off only from the lock menu at the top of a chat or with /encrypt.
- A message that could not be sent encrypted leaves a "Not sent" line in the chat (with Set up and Details) instead of a pop-up. Nothing on that line sends the text unencrypted.
- /encrypt off <nick> typed in a channel now acts on that nick.

### Security fixes from twelve rounds of independent review

- The server keeps protecting a chat you have a saved encrypted session with. It goes back to plain text only when you turn encryption off for that person, and your "off" always wins.
- When the server cannot tell whether you accept encryption from someone (no keys yet), it says so instead of guessing either way, on every path: key requests, CTCP and same-server chats.
- A contact's "encryption off" is tied to the key it came with. A new key for that nick does not inherit it.
- Turning encryption off for a contact checks who they are again after you confirm, and stops if their key changed meanwhile. An "off" is saved once for all your devices, and an old one is not sent again after a reconnect.
- A refused same-server setup carries no identity keys.
- Words written in an encrypted chat stay there: Up/Down recall, the GIF search and a set-aside draft never take them to another chat or to the GIF service unasked.

### Private messages

- PM Protection has "Turn off private messages" (off by default). With it on, a stranger's message gets one short notice in reply, at most once an hour per sender and 20 times an hour per account. People on your allow list still reach you.
- Copy nickname in the nick menu. The New Message list puts the people you talk with most first.

### Alerts and the lock screen

- Pushes show no message text while your vault is locked, also after a server restart or update, until you unlock again. Auto-lock takes away readable previews already on screen.
- Pushes for your own highlight words. The words leave the server's memory as soon as the vault locks.
- Tapping an alert opens its conversation (also on iPhone, and when the app is already open), scrolls to the message and highlights it, also after the phone wakes.
- No alerts for the chat you are looking at. "Notify me for" applies in the app too. A bouncer's playback is quiet and never pushes. A coloured nick counts as a mention.

### Keyboard and screen reader

- The chat list, menus, dialogs and emoji picker work from the keyboard and are named for screen readers. Arrow keys move, Enter opens, and Escape closes and puts focus back where it was. Alt+Up/Down moves between chats, Alt+Shift+Up/Down between chats with unread messages. New messages can be read out. The README has a shortcut table.

### Message box

- An emoji button in the message box.
- Nick and other suggestions complete only the word you are typing. Load older is a button.
- The GIF picker never sends a result of earlier search words.

### Phones and screens

- No zoom-in on fields on iPhone, every window and menu has a reachable close button, switches keep their shape, and narrow phones fit.
- Plain words on every screen, with technical terms in small grey text. Escape and Back close the top question or window first. Theme edits ask before they are lost. Notepad confirms each save and asks before unsaved changes are lost.
- Closing a window and opening the next one no longer leaves the app.

### AI, translation and now playing

- DeepSeek for Translation and the AI bots: V4 Pro (default), V4 Flash or another model name.
- AI memory is kept per provider. Bot and key saves are confirmed one by one and survive a dropped connection.
- /np reads ListenBrainz (/np lb) as well as Last.fm (/np lfm).

### Encrypted reactions while you were away

- Encrypted reactions made while all your browsers were closed now show when you come back, and your own reach your other browsers. What your browsers know of a chat's encrypted reactions is one record, sealed with your account key and padded to a fixed size; each reaction is padded too. Clear History removes that record.
- Messages are opened exactly as in 0.5.50. Reactions are opened after them and never skip a key, so a reaction cannot make a message unreadable. A differential test checks this against 0.5.50 on random input.

### Settings

- Appearance saves from several browsers no longer undo each other: each switch keeps its newest change. A setting too large to sync stays on this device. A storage error never takes settings back to an older value.

### Known limits of the reaction catch-up (none of them holds back or loses an ordinary message)

- If someone reacts while all your browsers are closed and then sends more than 100 new encrypted messages before you open the chat, that reaction is lost.
- After a jump from search or a notice, reactions on that page show once you scroll through it.
- After a server restart, a bouncer's replay can bring back a cleared channel reaction.
- A reaction in a brand-new encrypted chat that none of your devices has opened shows as an unreadable line, as before.
- A reaction you made on a browser that closed before it could pass it on reaches your other browsers only when that browser is opened again.
- Tabs from before the update can show reactions differently until they are reloaded.
- A reaction missed while another device locks or unlocks the vault shows after the next reload or reconnect.
- In a private chat with a user named "status", reactions are live only.
- Rarely, a reaction waits for the next reconnect, unlock or reload.

### README

- Install steps come first, and the old release notes are out of the README.

## v0.5.50 (December 2026)

Security release. An independent audit of the end-to-end encryption in v0.5.49 found 64 issues: 5 critical, 10 high, 13 medium, 27 low and 9 informational. Most of them are about a CryptIRC server that lies to the browser in its answers, without changing the app's code. All of them were worked on. A second independent audit of the release candidate then confirmed 59 more findings: none critical, 2 high, 17 medium, 34 low and 6 informational. All of them were worked on too: they are mostly the last items of each section, and some corrected the items above them. Where a problem can only be partly fixed, the item says what is still not protected, and **Known limits** at the end lists all of it in one place.

### What you will notice after updating

- **Unlock once, on a browser you already use.** After updating, open CryptIRC in a browser you were already signed in to, and unlock your vault and your encrypted chats there. That first unlock does four things by itself: it saves your encryption settings with a date and a "fully upgraded" mark, it replaces the keys other people use to start a chat with you, it tells the server which chats and channels your browser treats as encrypted, and it records your PM protection setting for the server. Until then: if you keep "Encrypt private messages" off but still have old encrypted chats, the terminal client, MCP and bots cannot write to those people; strangers' encryption key requests get no answer while your vault is locked and the server has no record of your PM protection setting yet (people you know are answered as before); and a new or signed-out browser asks "Check these encryption settings", because the saved settings carry no date yet.
- **New questions in a few places.** CryptIRC now asks where it used to decide by itself. On a new or signed-out browser: "Check these encryption settings", "No encryption settings found" or "Load old encryption data from the server?" (see the next section). When you sign in as another account on a browser that holds an account's saved data: a question before that data is removed. When an encryption setup arrives without post-quantum protection: try again, or accept it once. When you write to a nick that has an encrypted chat with you on another of your connections: "Is the bob here someone else?". When you type a command in an encrypted chat whose text would leave unencrypted: "Send it anyway?". Questions that let something leave unencrypted open with Cancel selected and ignore a quick or held Enter: click the button, or Tab to it and press Enter.
- **The safety phrase is now 26 words.** The phrase you compare with a contact is 13 words from your keys and 13 from theirs. Both of you see the same 26 words, in the "now end-to-end encrypted" line and in `/encrypt verify` and `/encrypt trust`. Before, the 12 words came from one calculation over both sides' keys, and someone in between with a lot of computing power could have made the two sides match. If your contact still sees 12 words, their CryptIRC is 0.5.49 or older: `/encrypt verify <nick>` shows that phrase too, marked as the weaker check. Contacts you already verified stay verified.
- **You can replace your recovery code and encryption key: `/encrypt new-recovery-code`** (or **Change recovery code** in the Encryption panel). It gives the account a new recovery code and locks everything the account stores on the server again with a new key. Use it when someone may have seen your code, or when a device that remembered encryption was lost. You need your current code. Nothing changes until you have saved the new code. Once the change has started, keep both codes until the page says Done: from then on the server can complete it even if the page closes, the connection drops or the server restarts (the page says "The change is made" as soon as the server confirms, and a page closed in that moment says at its next load that your change went through and asks for the new code). Afterwards the old code stops working, your other devices and tabs ask for the new code, browsers that remembered encryption forget it (the one you made the change on remembers the new key by itself), and a CryptIRC page that has been open since before the update has to be reloaded. Your server passes the change on, so check each device: `/encrypt fingerprint` shows how many times the code was changed, the same number on every device that has the new code. Your contacts notice nothing: your identity keys and safety phrases stay the same. What it does not do: someone who already had your old code and a copy of the server's data keeps what was in that copy, and what they stored on the server with the old code before the change is carried over. If that is the worry, also run `/encrypt reset-identity`, `/encrypt rotate`, and compare safety phrases with `/encrypt verify`. `/encrypt forget-device` now points to this command for a lost device.
- **`/encrypt classic <nick>` is new, for one case.** When an encryption setup arrives without post-quantum protection although the other side supports it, CryptIRC stops and asks. This command is the answer "set it up without it this once" (see *Session setup, replay and long messages*).
- **The keys other people use to start a chat with you are replaced every week.** These are the signed prekey and the post-quantum prekey that your CryptIRC publishes. A replaced pair is kept for 33 days, so a chat someone started with it still opens, and is then deleted from the server and from the chat sessions open on the browser that does the replacement; each of your other browsers deletes its copies the next time it is unlocked, and a chat session that is not loaded (for example a chat that is off) keeps its copy until it is used again. Before, both stayed for the life of your identity and were never deleted: the first messages of a chat that was set up without a one-time key could be opened much later by someone who had recorded them and then got hold of your encryption key and the server's files. Existing accounts get new keys the first time a browser unlocks encryption with this version. In normal use you notice nothing. Rarely: if someone set up a chat with you, nobody wrote in it, and more than 33 days passed since that key was replaced, sending there is held with "The encrypted session with X was set up too long ago to answer in" until you restart the session; and a very old setup can show "X started Signal encryption with a key this account no longer has. Ask them to restart the Signal session."
- **A new vault passphrase needs at least 10 characters.** A new vault and a passphrase change need at least 10 characters with at least 5 different ones, not a common password and not your user name. Before, even a one-letter passphrase was accepted. An existing vault keeps opening with the passphrase it has; if that one is weaker than the rule, you get advice to change it (Settings → Profile → Change vault passphrase), at most once a month. A change protects the vault from then on. It keeps the key that encrypts the vault's data, so a copy of the server's files made before the change still opens with the old passphrase; the app says so after a change.
- **The terminal client, MCP and bots are refused for more chats.** They cannot encrypt, so they are now kept from every chat your browser treats as encrypted, not only from chats with a saved session (see *Other clients and the server-side guard*). The terminal client says why: "🔒 Not sent: bob is end-to-end encrypted in CryptIRC, and this client cannot encrypt. Send it from the CryptIRC app, or turn encryption off for bob there first (/encrypt off)."
- **Unencrypted lines in an encrypted chat are marked everywhere.** The "⚠️ [NOT ENCRYPTED]" mark now also shows in history, after a reload, on your other devices and in search (see *Clear text and commands in encrypted chats*). In chat windows, a notice from a server now shows its source in the nick column (`-irc.example.net-`, or `-server-` when there is no sender) instead of "—". That includes WHOIS answers, "not sent" notices, delivery warnings and bot results from your CryptIRC server.
- **An undelivered encrypted message is not sent again by itself.** It shows "⚠ not sent" with **Restore draft**, and you decide (see *Nick changes and "never in clear"*).
- **Shared-key channels on a new or cleared browser:** for a key made before this version, sending waits for your own choice. For a key made or rotated with this version it starts by itself when another member writes (see *Shared-key channels*).
- **Smaller things that look different.** When someone starts an encrypted chat with you, the "Messages with X are now end-to-end encrypted. Safety phrase: …" line appears when their first message opens, not when their key exchange arrives. A chat whose session has no post-quantum protection shows a `!` on its lock; that includes chats set up before 0.5.46, until you restart them. A new browser prints one "New browser: your encryption settings came from the server (…)" line after its first unlock; before it, a private message waits until the server has said which chats are encrypted, and a message that goes out unencrypted there says so (see the next section). Signing out can take up to 5 seconds longer when the server does not answer.
- **First sign-in: you choose your vault passphrase.** A new account used to see "Unlock Vault" and asked for a passphrase it had never chosen. Whatever was typed there first became the vault passphrase, with no second field to catch a typo. Now the first sign-in shows "Create your vault passphrase": you type it twice, the rules are shown, and a short note says what it protects. It can be your login password, but a different one is safer; changing or resetting the login password does not change it. The installer and `adduser.sh` mention it when they create a user. Accounts that already have a vault see "Unlock Vault" as before.
- **The question "Encrypt your private messages?"** now names the Signal Protocol and says that encryption works on every IRC network, with anyone who uses CryptIRC, also on another CryptIRC server (there you start it with `/encrypt on <nick>`).
- **Older versions keep working.** Contacts on 0.5.47–0.5.49 can still start and continue encrypted chats with this version, and a page of your own account that still runs one of them keeps working (tested against the code of all three). After you change a shared key on such a device or page, your updated devices ask once before they send with the new key (see *Shared-key channels*). The format of what is sent over IRC did not change. With such a contact you compare the 12-word phrase. Ask the people you talk to to update.
- **A new Help menu (Settings → Help).** Search every command as you type, start from the most used ones, or browse them by topic. Tap a command for examples and to put it in the message box. `/help <command>` uses the same list.
- Server, Settings and Logout at the bottom of the sidebar are now three equal buttons with icons, and panels such as Add Network have a ✕ in the top corner that works like their Cancel or Close button.

### A new or signed-out browser no longer believes the server

A browser with no saved CryptIRC data has only your recovery code to go by. That is a new browser, a private window, a browser whose site data was cleared, and any browser after you signed out. The recovery code proves the key, and nothing else. Until now such a browser took the server's word for the rest: whether the account was upgraded, which identity it has, which contacts you know and which chats are encrypted. Before its first unlock it still does for private chats your server does not list as encrypted (see *Known limits*).

- **Old-format encryption data is not loaded on the server's word.** A dishonest server could tell a new browser that your account "was never upgraded" and hand it chat sessions, channel keys, an identity or trust settings it had made itself, in an old storage format that the server can write. The browser took them, sealed them with your real key, and your other devices then adopted them. Four of the five critical findings were this. Now such data is loaded only when this browser itself knows of an unfinished upgrade (it started that upgrade, or you accepted the warning on this browser in the last 7 days), or after you read the warning "Load old encryption data from the server?" and press Accept. Cancel is the default. After Cancel the browser goes on with the data that is sealed with your recovery code, so an upgraded account keeps working there. A browser that opens by itself from a remembered key, with nobody there to ask, goes on the same way, says so in one line, and asks at `/encrypt unlock`.
- **"Fully upgraded" is now written where only your recovery code reaches.** New accounts carry it inside the keyring that only the recovery code opens; a new browser then refuses old-format data outright, with one line that says so and no question. All other accounts get the same statement inside their sealed settings at the next unlock of an updated device; a new browser refuses old-format data outright when the server returns those settings, and asks when it does not (see *Known limits*). Accounts that finish the old-keyring upgrade from now on also get a marked keyring, but the keyring from the middle of that upgrade opens with the same recovery code, so a server that kept it can still bring up "Continue an unfinished encryption upgrade?" on a new browser. `/encrypt new-recovery-code` ends that: it makes a marked keyring under a new code.
- **The upgrade dialogs say when to stop.** The "Encryption upgrade required" dialog and the prompt that shows a new recovery code now say: if this account already has a recovery code, do not continue, because the server is then not returning your real keys. They also say that a new account, or one that never used encrypted chats before, must press Cancel. Accounts still on the oldest storage format get the same upgrade question (there was none), and the advice to create new identity keys afterwards (`/encrypt reset-identity`), repeated until you did.
- **"Verified" is no longer taken from data the server could have written.** After an upgrade from an old format on a browser that has no copy of its own, contacts that were verified come back as encrypted but not verified, and need `/encrypt verify` and `/encrypt trust` again. The browser the account was used on keeps its marks.
- **A new browser says what it loaded, and asks when something looks wrong.** After its first unlock a new browser prints what the server gave it (how many contacts, encrypted chats and channels) and when those settings were last saved. It asks "Check these encryption settings" before using settings that were saved more than 30 days ago or carry no date, and "No encryption settings found" before starting over when the server returns none for an account that has a keyring. Cancel leaves the browser locked and changes nothing. Before, an empty or old copy was taken silently: contacts and "encrypted" marks were gone, and a new identity could be created and published. With an honest server you see the 30-day question in four cases: the first unlock after this update happens on a new or signed-out browser; nobody unlocked the account for more than 30 days; you only ever use browsers without saved data (always signed out, private windows), then about once a month; or a page of the account that still runs 0.5.49 (open since the update) saved the settings, until a device with this release unlocks, reconnects or saves them again. After Cancel, the advice says to reload CryptIRC on your other device first if it was open since the last update.
- **An older copy of a chat session is refused on a new browser too.** The server keeps one sealed copy of each chat's session state. A browser with saved data already refused a copy older than the one it knew; a new browser took whatever it was given. Your sealed settings now carry a floor for each chat, and a new browser refuses a copy older than that. After a lock, a recorded first message can also no longer set the same session up again on that browser.
- **A server answer that names another account no longer clears this browser.** Neither does an "account deleted" message that this page did not ask for: you are signed out, and the saved data stays, including the records that protect your encrypted chats. Only the answer to your own "delete account" on that page, in the last minutes, clears it. A sign-in answer that names no account is refused: nothing is saved, and you see the login screen. The browser used to remove all its saved data, including the records that protect your encrypted chats, when the server answered with another user name. Now it asks first ("This browser holds saved CryptIRC data of the account …"). Cancel keeps everything and signs you out. You see the same question when you really sign in as another account on that browser.
- **Smaller:** the version counters in the sealed settings, and the session revisions a browser records for itself, keep working above 2 billion (they were cut to 32 bits when read back).
- **A new or signed-out browser waits before its first unlock.** Before it can read your encrypted settings, such a browser sends no private message until your server has said which chats are encrypted, and it holds every chat your server keeps your other clients from (the chats your unlocked browser reported, chats encrypted on purpose, and saved sessions), also when your settings say "off": "E2E is locked on this device — run /encrypt unlock". Other chats follow your server's settings, and the first message sent unencrypted in each says so ("🔓 Sent without encryption. This browser has not unlocked encryption yet, so it follows your server's settings …"). An account that never set up encryption gets no such line and chats without unlocking, as before.
- **A new account's keyring always carries the "fully upgraded" mark,** whatever the server lists as stored. Before, one made-up name in the server's answer left it out, without a word.
- **Old-format data cannot pin your settings for good.** Version numbers taken from encryption data in an old storage format, after you accepted it, are capped. A later change on any of your devices now always wins over them, and they can no longer make the settings unreadable. Their save date and session floors are ignored.

### Nick changes and "never in clear"

- **An encrypted message is never sent again without encryption by itself.** When the server reported "the other person keeps encryption off" for a message your browser had just encrypted, the browser could send the same text again unencrypted. A server could use that on a message you had sent encrypted, by making up a nick change and a quit first (the fifth critical finding). That automatic re-send is gone in every case. The message is marked "⚠ not sent" with **Restore draft** and the chat says what to do. The restored draft goes out unencrypted only after your own `/encrypt off <nick>` or `/encrypt peer-off <nick>`.
- **A contact's other nick stays protected when the link ends.** CryptIRC follows a contact to another nick (bob → bob|away). The link ends when that nick quits, changes again, is taken by someone else, or you have not heard from it for 7 days. Before, the next message you typed to that nick then went out unencrypted, with no question. Now the nick is held: nothing is sent to it unencrypted until it writes back encrypted or answers with your contact's keys, or until you decide (`/encrypt on <nick>` or `/encrypt off <nick>`). The window says so and shows a closed lock. Typing there asks the nick for its keys (a few seconds for a contact on another server) and continues encrypted, or holds your draft with **How to fix**. Clear text from a held nick is marked `[NOT ENCRYPTED]`. More lines from the server (another nick change or quit, the server's own lists) do not release a hold.
- **Only an encrypted message proves that a nick is your contact.** A nick change announced by the IRC network, or a nick that answers a key request with your contact's public keys, is only followed: what you type there is encrypted with your contact's keys, so only they can read it, and the chat says once "erin seems to be bob under another nick … CryptIRC confirms it is them when erin writes back encrypted." A renamed contact still needs no prompt. A stranger who merely answers with a copy of your contact's public keys is not followed; before, that was enough to tie the nick to your contact's chat.
- **Another person under a contact's nick is told apart.** An encryption request under a followed or held nick that comes from a different identity is refused with a warning, before any keys are agreed. Before, it was accepted as a new contact and took the window over. If it really is someone else, `/encrypt on <nick>` (it asks first) starts a separate chat with them.
- **`/encrypt on` after `/encrypt off` holds your messages until the keys arrive,** whatever the server says. The same hold now covers lines still waiting in the send queue, and messages to a list of nicks (`a,b`) or to the `nick@server` form.
- **"Send normally" ends when they encrypt again.** Your `/encrypt peer-off <nick>` choice now also ends when their encrypted message arrived while this device was locked or reconnecting, not only for a message received live.
- **Many nick changes in a row hold, they do not let text through.** When more than 16 unproven nick changes of one encrypted contact are announced within 24 hours, CryptIRC can no longer tell which nick is theirs. Every nick without a chat of its own on that network is then held for 24 hours (services nicks excepted).
- **Smaller:** `/encrypt on <nick>` for a held nick continues the chat instead of ending in a dead end. `/encrypt off` for one chat no longer makes a locked page forget your other encrypted chats. A line tells you when a chat is sent normally because the other person keeps encryption off. The server drops its "keeps encryption off" mark for a nick when someone with encryption on takes that nick.
- **"Encrypted on purpose" holds also when your server sends no settings.** A chat you encrypted with `/encrypt on` whose keys have not arrived held your messages only after your server had sent your encryption settings on that page; a server that left them out got the next line in clear. Your own encrypted settings now hold it either way.
- **`/encrypt peer-off` no longer acts through a nick that only seems to be your contact.** For a nick CryptIRC follows to a contact without proof (erin seems to be bob), it changes nothing and says to run it for the contact (`/encrypt peer-off bob`), or `/encrypt off erin` for that nick; the **How to fix** pop-up offers the same. A nick proven by an encrypted message works as before.
- **The same nick on another of your connections is asked about once.** If you have an encrypted chat with bob on one connection and write to bob on another, CryptIRC first asks that bob for his keys. When the answer comes from the same person, the chat continues encrypted. Otherwise you are asked once: "Is the bob here someone else?", with Send unencrypted, Set up encryption or Cancel. Your answer is kept in your encrypted settings, so your other browsers and a reload do not ask again. Your server's names for the connections no longer decide this. They used to: a server that listed the same network under another name, or a network you removed and added again under a new id, got the message in clear.
- **An old tab no longer undoes a newer setting.** A change to "Encrypt private messages" or to one chat that a page could not save before its connection dropped is no longer sent again when it was changed on another device since; the page says so. Chats encrypted on purpose that are missing from the server's copy of your settings are put back there.
- **A held nick whose link ended stays held** (it used to be dropped 7 days later when the contact changed nick again).
- **The one-time question "Encrypt your private messages?"** now says that chats you already encrypted stay encrypted if you keep it off, until you turn them off (`/encrypt off <nick>` in a chat, or `/encrypt disable` for all of them).

### Session setup, replay and long messages

- **A missing post-quantum key is never silent.** If someone's keys arrive without the post-quantum part although they are known to have it (this identity had it before, under any nick, or their CryptIRC is known to be new enough), nothing is set up and nothing is sent. CryptIRC asks you: try again, or set this chat up without it (`/encrypt classic <nick>`, which counts for that one setup only). The same when someone sets up a chat with you without it although both of you support it: their setup is not accepted and their messages are held until you choose. Where a contact really has no post-quantum key yet, the chat still works and says so on every setup (before: once, and in three cases not at all). The lock keeps a `!` until the session is restarted with post-quantum protection; the Encryption panel and `/encrypt verify` say it too.
- **No second Send after storage hiccups.** After the app comes back from the background while the browser's storage was briefly unavailable, encrypted chats no longer re-check their settings again a few seconds later by themselves. Before, a message sent at that moment was held with "Press Send to try again" and needed a second Send. Nothing was ever sent unencrypted.
- **Replayed encrypted messages are not shown again.** Your browser now remembers which logged row each encrypted private message belongs to. The same encrypted line sent or logged again shows "🔐 Copy of an encrypted message you already received (it was sent or logged again). It is not shown again." It is never shown as a new message: not after a reload, not in another tab, not during a simultaneous start, and not when the server hands back an older saved session state. Your own history stays readable as before.
- **Key exchanges must carry their signed date.** One without it is refused from everyone. Before, the date was required only from contacts known to send it, so removing it let an old recorded key exchange escape the 30-day limit. You only notice if a contact still has a tab open from before 0.5.47: the chat says their key exchange arrived without its signed date and that they need to reload.
- **A key exchange that was used once cannot be used again** under another nick or on another of your connections.
- **A first contact is saved once their first message opens.** When someone starts a chat with you, their identity is kept only in the open page until one of their messages opens, which needs their real keys. A key exchange that someone on the way changed or signed again no longer leaves a wrong contact behind, and the real person is not shown as a "key change" afterwards. When you start the chat yourself, the contact is saved from their key answer at once, as before.
- **Part of a long message can no longer pass as a whole message.** A piece of a long message, repacked in the older message form, was shown as a complete message without its "part 1 of 2". Such a line is now refused as invalid.
- **A setup without post-quantum protection is held also when your own key does not load in time.** Your browser now remembers that your account has a post-quantum key when it publishes or replaces one and when you unlock, so a slow or missing answer from the server, or a server that hides the key, no longer lets such a setup through. Its message waits ("your encryption keys did not load in time") and opens or asks as soon as the key is there.
- **`/encrypt classic <nick>` counts once, and only for what it answers:** the held key exchange you accept, or the one key request it sends again for your own held setup. It is used up by that setup, and no longer lets other setups from that nick in without post-quantum protection for ten minutes, in either direction.
- **First messages of a new chat no longer fail because your keys loaded slowly.** A key lookup still waiting in the page's send queue, or without an answer, is no longer taken for "this account no longer has that key".
- **Strangers cannot block key exchanges or long messages as easily.** Stray fragments of unfinished key exchanges from many nicks no longer stop other contacts' key exchanges, and the server's joining of long messages lets a stalled message make room instead of turning new messages away as incomplete.
- **New contacts:** made-up key exchanges that do not fit your keys no longer use up the limit of new contacts per ten minutes, your own requests never count, and when the limit refuses someone the chat says so. The limit (4 per 10 minutes) also holds when many key exchanges arrive at the same moment; a setup that fails or is held gives its place back.
- **Weekly key replacement:** a key whose stored copy did not answer in time is no longer taken from chat sessions that still need it, and a listed key slot that answers but cannot be opened no longer stops old prekeys from being removed from sessions. `/encrypt reset-identity` deletes the old keys within seconds (see *Keys and devices*).
- **`/encrypt accept <nick>` keeps what was held.** After a key change, when your encryption keys load too slowly, the messages held under the new key are kept, the chat says so ("… Run /encrypt accept <nick> again in a moment."), and running it again opens them.
- **Replayed messages in another spelling are copies too.** The same encrypted line re-encoded (other JSON key order, spaces, the older message form) shows "Copy of an encrypted message you already received", not a second message.
- **Long messages:** a piece of a long encrypted message that arrives as a notice keeps its "part i of n"; a long compact message that arrived while all your pages were closed opens from history.
- **Failed lines:** one line that does not open no longer tells you to restart the session (it may not be from your contact); the advice comes when several in a row fail. Forged lines that claim a large gap are limited as intended.

### Keys and devices

The 26-word safety phrase, `/encrypt new-recovery-code`, the weekly key replacement and the passphrase minimum are described under *What you will notice after updating*.

- **A new encryption identity deletes the old one's prekeys within seconds** on the browser where you ran it (at its next unlock if you close it first). After `/encrypt reset-identity`, no chat setup made for the old identity can be answered.
- **Signing out forgets this browser on the server.** Signing out now also takes this browser off your list of remembered browsers (`/encrypt devices`). Without a connection the browser's saved key is deleted anyway, you are told, and the server is told the next time you sign in to that account on this browser. To close it sooner, forget the browser from another device (`/encrypt forget-device`).
- **Forgetting a remembered browser is written to disk before the server confirms it,** so a power loss cannot bring a forgotten browser back.
- **Messages that arrive out of order still open after a lock.** The keys for lines that were skipped (a later line arrived first) are now kept on this browser across a browser lock and a vault lock, sealed with your encryption key. A message whose key is not on this device says so ("… its message key was already used or is no longer kept here. The chat itself is fine, and restarting the Signal session will not bring this message back.") instead of suggesting a restart that cannot help.
- **Message keys kept for your other tabs are removed after ten minutes** by an open page, also in a quiet chat and when a chat's history is cleared. A browser that is closed before then keeps them in its sealed copy on disk until it is opened again. After ten minutes they no longer open anything.
- **Identity keys cannot be exported from the page that made them.** Until now that was only true after the next reload.
- **The built-in post-quantum (ML-KEM) code is pinned.** The page runs it only if it is exactly the reviewed file, and the file's header now lists everything it contains. If a proxy in front of your CryptIRC rewrites JavaScript, the browser refuses the file; chats are then set up without post-quantum protection and say so.
- **A dropped connection no longer locks encrypted chats.** A dropped or stalled connection while your browser re-checks your encryption settings (after a reconnect or at page load) used to lock encrypted chats with "Your saved encryption settings could not be authenticated". The browser now waits and tries again, and a browser that remembers encryption opens by itself once the connection is back. Settings that really do not check out still lock. A browser whose storage is full or blocked says so and tries again.
- **The auto-lock also locks the remembered key.** While this browser is locked, the server gives the key it keeps for this browser's remembered encryption to nobody until you enter your vault passphrase on this browser. Before, someone at the locked browser with developer tools could open the remembered key.
- **Forgetting a browser** that is not on your list no longer pushes earlier forgotten browsers off the server's list. A browser that lost its record of your keyring asks for the recovery code once, even when it remembers encryption.
- **A locked browser says so and asks for your vault passphrase.** A browser that the server holds locked (its auto-lock, or a lock from another session of your account) now says so and asks for your vault passphrase, then opens from its remembered key as usual. It asks by itself once per page; `/encrypt unlock` asks each time, and there Cancel goes on to the recovery code. Before, it could keep saying "Could not reach the server … reload" at every load, and reloading never helped. `/encrypt devices` shows which remembered browsers are locked.
- **Unlocking a locked browser is more reliable.** It no longer depends on reading the browser's key storage at that moment (which often fails right after a phone wakes up), and a second tab reconnecting during the unlock no longer locks it again.
- **A recovery-code change carries over only what is yours.** It no longer carries over, as yours, contact keys, "verified" marks, an identity statement, or "encryption off" / "send normally" settings that reached the server while the change ran. It also no longer carries the "made by you" statements of a shared key that the changing page had not loaded itself. The page says how many such entries were left out.
- **Settings you change during a recovery-code change are no longer lost.** They are saved once the change is done.
- **An unfinished recovery-code change is cleaned up.** The server drops a change that was started and never finished after 30 minutes, and accepts no staged record larger than a normal write.
- **`/encrypt fingerprint` shows how many times the account's recovery code was changed.** After a change, every device that has the new code shows the same number.

### Shared-key channels

- **A channel where others write with a shared key this browser does not have holds your messages.** Before, a server could leave an encrypted channel out of what it told a new browser, and your next line there went out in clear. Now, once a shared-key line has arrived in such a channel, your text is held with a reason until you add the key (`/encrypt add`) or run `/encrypt off` in that channel (remembered on this browser) to allow plain text there. Where your encryption settings already say that encryption is off for that channel (`/encrypt off` under an older CryptIRC, or for an older key on this connection, on any of your devices), it does not hold. This also applies to a member who simply does not have the key yet.
- **A new browser starts sending by itself only where that is safe.** A new or cleared browser, or another of your devices, reads a shared-key channel right away but holds your messages until it can trust the key. Up to 0.5.49 a message from another member released that hold for every key. A server that could once read your stored keys (from the time before recovery codes) could write such a message itself. So now:
  - For a key **made or rotated with this version**, the hold ends by itself when another member writes with the key, as before. The server never had such a key in a form it could read, and the key's stored record carries a sealed mark that says so. A key that a member made with this version, and that you add from its key code, counts too.
  - For **every older key** it needs you: **Send anyway** (`/encrypt send-anyway`), the key code a member gives you (`/encrypt add`), or a rotation (`/encrypt rotate`). Rotate an older key once (every member adds the new key code) and its channel starts by itself from then on. Adding an old key's code again does not change this.
  - Reading is not affected, and browsers that already send keep sending with the key they have (see the next item for a key that is changed later).
- **A changed shared key is taken over only when one of your own devices changed it.** A browser that already sends in a shared-key channel used to switch to any newer key the server delivered for it, with the line "The shared key for #chan was changed on another of your devices or tabs … Messages now use the new key." A server that could once write to your account's storage (before the recovery-code upgrade) could have prepared such a key, delivered it later and read what you sent next. Now the stored record of a key says, sealed with your recovery-code key, that one of your devices stored it by your own action (key made, rotated, key code entered, `/encrypt scope`). Only then does your other browser switch by itself. Otherwise it reads with the new key, holds your messages and says "⚠️ The shared key for #chan was changed (key generation N), but this browser cannot confirm that one of your own devices did it." Choose **Send anyway** if you changed the key yourself on a device that still runs 0.5.49 or older. If you did not, do not send: ask a member for the key code (`/encrypt add`) or rotate the key (`/encrypt rotate`). Send anyway counts for that browser only; your other devices ask too.
- **The same for `/encrypt scope`.** An older key "for all connections" that turns up in a connection's own slot is used without asking only when the record shows that one of your devices moved it there. Before, a server that knew such an old key could put it back in place of a newer one.
- **Devices on different versions.** After you rotate a key, add a key code or run `/encrypt scope` on a device or in a tab that still runs 0.5.47 to 0.5.49, each updated browser that already sent in that channel asks once. Update all devices and reload open tabs to avoid the question. Nothing is asked right after updating for keys a browser already used.
- **An unconfirmed key's generation and key id stay out of your settings,** so your other devices and new browsers do not take it over. The channel stays marked as encrypted there: where your other devices used an older key for all connections, they hold on that connection (never in clear) until you rotate the key or add the key code there. Its key code is shown only after a question (`/encrypt share`, Copy Key): do not hand it to others unless you changed the key yourself.
- **A key that arrives in the middle of a send is not used for the rest of that message.** The message is held: "Encryption changed while preparing this message. Try sending it again."
- **A recovery-code change keeps these sealed statements** for the keys the changing page has loaded (it loads all of them when encrypted chats are unlocked). A statement for a key it has not seen is left out; that key then waits for Send anyway, its key code or a rotation.
- **Messages from your own nicks never start it.** A new browser now also knows your nicks from your sealed settings and from the key's own record, so a server that reports a wrong nick to that browser changes nothing.
- **The texts say what a member's message shows.** It shows that the key is in use, not that it is the newest key. After a key change, a removed member who works together with the server, or a member who has not added the new key yet, can still write with the old one. The chat line now reads "bob just wrote with the shared key for #chan. You can send now." To be sure, add the key code a member gives you or rotate the key.
- **Rotating a key says what it does.** The panel and the chat no longer suggest that holders of the old key lose access at once. They say: give the new key code to every member; until they add it (`/encrypt add`), their messages still use the old key, you cannot read them here, and anyone who has the old key can.
- **A shared-key message from someone whose clock is off stays readable after a reload.** A message from a sender whose clock was 20 to 60 minutes off was shown when it arrived and then read "already received" after a reload. It now opens again, because the browser also goes by its own clock at the moment it received the message.
- **Your other devices follow a new key for an older channel key.** After you rotate a key that worked on all your connections, or add a new key code for it, your other updated devices now use the new key on that connection by themselves, as for any other key. Before, they held your messages there.
- **A removed key stays removed.** After `/encrypt off` or `/encrypt scope`, a server that hands the removed key back is refused ("re-sent an OLDER key … ignored"), on this browser and on your other devices once they have your settings.
- **A key record with an impossible key number is refused.** A record the server prepared with a huge key generation could make a channel unusable for good; such a record is now ignored, and an account that already got one goes on with its next key (`/encrypt rotate`).
- **After the device clock was ahead.** If this browser's clock was set ahead and is right again, shared-key messages were withheld until real time caught up, without saying why. The message now says so, and `/encrypt clock-reset` (asked first) checks messages by the current clock again.
- **Send anyway after a reconnect.** Choosing Send anyway while the page reconnected no longer gets lost; if the key really changed meanwhile, you are told.
- **Encryption panel.** For a channel whose messages are held because its key is missing here, the panel says "Messages Are Held" and why, and offers Import Key and Allow Plain Text Here, instead of "Not Encrypted — Messages are sent in plaintext".
- **New keys get the mark in older chats too.** A key made or rotated with this version now always starts by itself on new browsers (when a member writes), also in a chat that had a key from before key ids were recorded.

### Clear text and commands in encrypted chats

- **Typed commands in an encrypted chat ask before anything leaves in clear.** A mistyped command such as `/mee …` used to go to the IRC server as a raw line, with your text, without a word. Now CryptIRC asks first ("/mee is not a CryptIRC command. This chat is end-to-end encrypted, but an unknown command is sent to the IRC server as typed, unencrypted …") and keeps your text in the message box. It asks the same for commands whose text goes unencrypted to the IRC network or to your CryptIRC server: `/quote`, `/raw`, `/ctcp`, `/note`, `/tell`, `/q`, `/seen`, `/8ball`, `/roll`, `/shorten`, `/mode` with words that are not mode letters and names, a line that starts with "/ ", and a topic, away message, real name, quit message or kick reason typed in an encrypted private chat. It also asks when the window is an ordinary one but the command names an encrypted chat. Forms without text of yours (`/roll 2d6`, `/seen erin`, `/notes`, `/ctcp erin VERSION`), plain queries such as `/whois`, `/stats u` or `/motd`, and all commands in ordinary chats and the status window work as before.
- **Commands to services and operator commands do not ask.** `/ns`, `/nickserv`, `/identify`, `/id`, `/register`, `/ghost`, `/regain`, `/recover`, `/cs`, `/chanserv`, `/oper`, `/shun`, `/gline`, `/zline`, `/kline`, `/kill` and `/squit` name their own addressee (NickServ, ChanServ or the IRC server), so what you type after them cannot be mistaken for a message to the open chat. They work the same in every window. As before, what you type after them is not end-to-end encrypted.
- **A raw line or a CTCP with text aimed at an encrypted chat never leaves the browser.** `/quote PRIVMSG bob :text`, `/raw NOTICE bob :text` or `/ctcp bob FOO text` for an encrypted chat is refused in the browser, from any window: "🔒 Not sent: bob is end-to-end encrypted, and a raw IRC line is sent as typed, without encryption. Use /msg bob <text> or /me to send it encrypted." This covers chats only the browser knows as protected: one that is being set up, a held nick, a nick followed to a contact. Before, only the server refused such a line, after the text had reached it, and only for chats it knew. `/ctcp bob VERSION`, `TIME`, `PING`, `CLIENTINFO` and `SOURCE` still work.
- **The IRC server's "Unknown command" answer is shown.** When the IRC server does not know a line you typed, the chat now says "⚠ The IRC server does not know the command "MEE". Your line was not delivered to anyone in the chat." It used to be dropped.
- **"Send in clear anyway?" needs a deliberate answer.** These questions (topic, away, real name, quit message, lookups, translation, the new command questions, and Send anyway in a shared-key channel) open with Cancel selected. They ignore the Enter that sent the line, a held Enter and a quick second press. Click the button, or Tab to it and press Enter. Before, any Enter confirmed them, also a held one.
- **Clear text in an encrypted chat is marked everywhere.** A line that arrived unencrypted in an encrypted chat is marked "⚠️ [NOT ENCRYPTED]" also when it is loaded from history, after a reload, on another device and in search, and also when it claims to come from a server. Before, only the live line was marked. Lines from before the chat was encrypted are not marked. A history row can no longer take the look of CryptIRC's own status lines. In an encrypted private chat an unencrypted line is marked whoever it claims to come from, and a private notice shown in an encrypted chat is marked too.
- **Your draft is not stored in clear.** The reload for an update keeps the draft of an encrypted chat sealed with your encryption key. With encryption locked it cannot be kept, and the reload question says so before you lose it. A line that was waiting to be sent in an encrypted chat is no longer written to browser storage with its text; after a reload the chat says that a message was not sent and that its text was not kept. The same for a draft typed in another window that names an encrypted chat (`/msg bob …`). A line typed in an encrypted chat stays in this device's input history, sealed, and is not uploaded, also when you cancel the question.
- **Kick from the nick menu sends no reason in an encrypted channel.** It no longer asks for one: IRC would show the reason in clear.
- **`/ text` (a slash and a space)** typed in an encrypted chat asks first like any unknown command; it used to go to the IRC server as a raw line without a question. `/mode` asks when what follows is not mode letters and names (`/mode #chan +o erin`, bans, keys and limits work as before); `/quote` and `/raw` with a query word and more than three words ask too.
- **Lines typed in an encrypted chat stay on this device, sealed,** also an away message, a part reason or a line you cancel at the question, and also in a chat encrypted on purpose that is not set up yet or for a held nick. They are not uploaded with your input history.
- **Lookups, translation, the GIF picker and search** treat a chat encrypted on purpose that is not set up yet, and a held nick, as encrypted.
- **In an encrypted private chat an unencrypted line is marked "NOT ENCRYPTED" whoever it claims to come from** (only your current nick on that network counts as you); a private notice shown in an encrypted chat is marked too. An IRC event addressed to a private chat (only a lying server sends one) is shown in the status window. A history row of an IRC event that does not have the server's form is shown as a notice with its source.

### Other clients and the server-side guard

The terminal client, MCP tools, bots, the AI and perform commands cannot encrypt. The server keeps them from writing clear text into encrypted chats. It used to go by saved sessions and its own copy of your settings, which left gaps.

- **They are kept from every chat your browser treats as encrypted.** That now includes a contact who changed nick, a chat you encrypted on purpose that has no session yet, and chats that stay encrypted although the server's copy of your settings says "off". Your unlocked browser tells the server which chats and shared-key channels these are. The server's settings file can no longer remove that protection.
- **If you keep "Encrypt private messages" off and still have old encrypted chats,** the terminal client, MCP and bots can write to those people again once you have unlocked encryption in the browser one time after this update. Chats you turned off there are open as before. Chats your browser itself keeps encrypted stay closed for these clients until you run `/encrypt disable` or `/encrypt off <nick>` in the browser.
- **Commands CryptIRC does not know are refused when they name an encrypted chat.** From the terminal client and MCP, an IRC command CryptIRC cannot check (for example REDACT or METADATA) is refused when one of its parameters is the name of an encrypted chat or channel. A name inside a longer text (`XYZ :bob some text`) is not looked at; that text goes to the IRC server as typed. MCP can set a channel mode there only when it carries no text (op, voice, flags); the terminal client can still set modes.
- **Perform commands are checked every time CryptIRC connects a network.** One that would write into an encrypted chat or channel is not sent, and you are told in the status window ("🔒 A perform command of this network was not sent …"). MCP can no longer save such a command.
- **A perform command whose target became encrypted later is not repeated at the next automatic reconnect.** When a chat or channel becomes end-to-end encrypted while a network is connected, you are told at once in the status window that a perform command writes into it. When the connection drops, CryptIRC reconnects the network without that command. The connection is not interrupted for this.
- **A network's configured quit message is not shown in an end-to-end encrypted channel.** Disconnect and a bare `/quit` use the default text there, and the app says why. To send a quit message there, type `/quit <text>` and confirm.
- **A part reason from the terminal client is checked.** `/part #chan <reason>` used to put the reason on IRC as typed, also in an end-to-end encrypted channel. Now the reason is dropped there and you are told; in ordinary channels the whole reason is sent.
- **Nick changes no longer crowd out a contact's followed nick.** The server follows up to 8 nicks per chat. A contact who changes nick again and again can no longer push out the nicks followed for your other contacts, and someone who takes a contact's free nick and renames can no longer push out the nick the contact moved to.
- **MCP cannot change a network's real name while that network is in an encrypted channel.** The real name is sent at every connect and shown in the channels you join, the same reason MCP cannot send a SETNAME there.
- **Reactions and confirmed clear replies from other clients take the guard.** Only a CryptIRC page can send a reaction or a confirmed clear reply under its own rules; any other client is held to everything the server knows is encrypted. A perform command is checked as soon as a new encrypted chat is saved, not only when a browser reports it.
- **MCP's network checks look only at what applies to that network.** Adding a network through MCP is no longer refused because a channel or chat with the same name is encrypted on another network.
- **MCP cannot change the real name in the same call that removes an encrypted channel from auto-join.**

### Key requests from other servers

- **One account can no longer empty your one-time keys.** Another account on the same CryptIRC server can take at most three of your one-time keys a day. It was two a minute, which emptied a pool of 20 in ten minutes.
- **One host cannot keep other new people out.** Someone who changes nick again and again could keep everyone else's first key request unanswered. One host now gets at most three new conversations per ten minutes.
- **People you know have their own reserve.** Contacts have a small reserve of one-time keys and their own "wants to encrypt this chat" prompt, so strangers on the same host cannot use them up.
- **"Busy" instead of a false "they've been asked".** When CryptIRC could not show you the prompt because too many were waiting, the other side is told "busy, try again later". After you chose "Not now" (for a day), or when the sender is on your ignore list, they are still told that you were asked. Nothing is sent unencrypted.
- **PM protection: while your settings cannot be read, strangers get no answer.** With the vault locked and no record of your PM protection setting on the server yet, a stranger's key request was answered as if protection were off. Now it gets no answer; people you know are answered as before. The record is written every time you unlock.
- **You are told when a stranger gets your keys.** When someone you never talked to asks for your encryption keys and gets them, the status window says so ("🔑 erin asked for your encryption keys and CryptIRC sent them …"): at most once per nick and four times an hour on each network connection; the count starts again when the connection reconnects. Since 0.5.50 also when the person asking is another account of your CryptIRC server. Good to know: your encryption identity is one per account, the same on every network (see *Known limits*).
- **A channel message that merely starts with CryptIRC's key-exchange name is no longer hidden.** Only real key-exchange lines addressed to you are handled silently. Any other line that starts with it is handled like any other CTCP request: with CTCP alerts on you see "CTCP CRYPTIRC … detected"; like other CTCP requests it is not shown as a message or kept in your logs.
- **PM protection also covers accounts on your own CryptIRC server.** With PM protection on, another account on the same server that you don't know gets nothing when it asks for your encryption keys, as someone on IRC would; and you are told ("🔑 … asked for your encryption keys") when such an account got your keys. People you know are answered as before. A stranger account also can't tell from the server's answers whether a nick belongs to an account here: not while its own connection is still connecting, not with the request form of older pages, not through the reply-in-clear check or the fast relay of a first message.
- **One account, one budget of one-time keys.** Another account on your server can take at most three of your one-time keys a day in total; it got three more through a second route.
- **People you wrote to stay recognised during a flood** of key requests from new nicks, and **your AI bot's replies don't count as you writing:** a stranger your bot answered is still a stranger to PM protection. **Your bot's replies stay the bot's** also when a bouncer plays them back.
- **Accounts on your server can't crowd out your contacts.** Together they get the share of one IRC host in the looks into your history that recognise people you wrote to.
- **A wrong clock on an IRC server no longer stops encryption setup.** Key requests and answers stamped more than a minute late were ignored without a word. Now they work (except old requests played back in the two minutes after connecting), and the status window says once a day that the clocks differ. The two minutes after connecting are timed by when the lines arrived, not by when the server got round to them, and the clock notice can no longer be hidden from you by many other accounts.
- **Post-quantum protection is expected from a known identity under a new nick too.** If someone you know had it arrives under another nick or network with keys that lack it, nothing is set up and you are asked. A contact known to run an older CryptIRC always gets the key exchange in the form it reads, whatever an unprotected flag in the key answer says.
- **"Turn on" now always reaches the person who asked.** After you press Turn on in a "wants to encrypt this chat" prompt, your CryptIRC tells the other side's CryptIRC that the chat can be encrypted now. On networks that pace automatic lines slowly, that message could leave before the "encryption is off" answer it follows, and the other side ignored it: their chat stayed at "They've been asked" for good. Automatic key-exchange lines on one connection now leave in the order they were queued.

### Corrections to earlier release notes

The audit showed that some sentences in older sections said more than the code did, and this release changes what some others describe. Those that would mislead a reader today are marked in place.

- **0.5.47, "A server can no longer turn your encrypted private chats into plain text."** That held for a forged "they keep encryption off" on a browser that knew the chat. It did not hold in two cases: a server could get an already encrypted message sent again in clear through a made-up nick change, and a new or signed-out browser took settings the server had made. Both are fixed above. What is left for a new browser is under *Known limits*.
- **0.5.47, shared-key channels: "holds sending … until a member's live message opens with that key" and "it stops a server from handing you an old key on its own".** A server that knows an older key (from the time before recovery codes) could write that message itself. Since 0.5.50 a member's message releases the hold only for a key made or rotated with 0.5.50 or later, which no server ever held in a readable form; for every older key, Send anyway, the key code or a rotation does. The second sentence also said too much: a member's message shows that a key is in use, not that it is the newest key (see *Known limits*).
- **0.5.46, "Encrypted chats follow nick changes … only when the nick change is proven (the IRC server announced it, or the message opens with that chat's keys)".** An announced nick change is not proof, and until 0.5.49 a nick could also be tied to a contact from a key answer with the contact's public keys alone. Since 0.5.50 such a nick is only followed, and only an encrypted message proves it.
- **0.5.47, "you are told when a chat has no post-quantum protection".** Until 0.5.49 that was true for a first contact and for contacts already known to have it, not in every case. Since 0.5.50 every setup without it says so and the chat is marked.
- **0.5.47, long messages: "nobody in the middle can cut, reorder or swap them".** One way was left: a piece repacked in the older message form. Closed above.
- **0.5.47, "Replayed key exchanges are refused … also during a simultaneous start and across reconnects".** A used key exchange could still be taken again after a lock, or under another nick or connection. Closed above, within the stated limits.
- **0.5.49, PM protection: "to them you look like an ordinary IRC user".** That was too strong. Your CryptIRC does not answer a stranger's key request. It still answers CTCP VERSION with its name and version, like any IRC client, and the automatic reply PM protection sends to a stranger names CryptIRC. Both are unchanged in this release.
- **0.5.49, shared-key history: "… and so is a message whose logged time is far from the time sealed in it".** Since 0.5.50: unless it was logged when this browser received it (up to an hour apart).
- **0.5.44, "your next message is stopped before it goes out and sent again normally by itself".** Since 0.5.47 CryptIRC asks first for a chat you encrypted. Since 0.5.50 no encrypted message is sent again in clear by itself, in any case.
- **0.5.28, `/encrypt verify`: "The earlier DH-key-only phrase and fingerprint still appear".** Since 0.5.50 `/encrypt verify` shows the 26-word phrase and, labelled, the 12-word phrase of 0.5.28–0.5.49. The phrase of releases before 0.5.28 is shown only for a session that has no signing key saved.
- **0.5.49, "a forgotten browser can't open its saved key again even with developer tools".** That holds for a copy whose page had not fetched the server's secret before it was forgotten. Every automatic open hands the secret to the page, so whoever controlled that page earlier could have kept it. And a copy of a browser's storage includes its sign-in: while that session is alive and the vault is unlocked, it can ask for the secret itself, unless the browser's own lock is on (since 0.5.50).
- **0.5.49, long messages: "The first long message of a new encrypted chat with a contact whose version is not known yet goes … in the older format".** Not when their key answer said their CryptIRC reads the compact format: then it goes compactly. That flag is not protected, so someone on the path can make such a first message unreadable to 0.5.48 or older (as they can by dropping it). Since 0.5.50 the flag never overrides what the contact's own messages showed.

### Known limits

What this release does not protect against. Each point is what is left of an item above, or a limit of the design.

- **The app's code comes from your CryptIRC server.** Everything above is about a server that lies in its answers. A server that changes the code it delivers to your browser can do whatever the app can. Run CryptIRC on a server you trust.
- **A new or signed-out browser has only your recovery code.**
  - It cannot notice that the server returned a real but older copy of your encryption settings, up to 30 days old, with the matching older sessions. What changed after that copy is unknown on that browser: a contact added since shows as a first contact instead of a key-change warning, a chat or channel encrypted since reads as not encrypted (a channel holds once a shared-key line is seen there, unless that older copy says that encryption is off for it), and an identity replaced since is not known. The browser shows what it loaded and the save date; if something you know as encrypted is missing, do not write anything private from that browser. Two things weaken the 30 days: a browser that was once given an old copy and comes back later puts a new date on it, and the rule needs your device's clock to be right.
  - Before its first unlock, a new or signed-out browser cannot read your encrypted settings. It holds the private chats your server lists as encrypted, and follows your server for all others: a lying server can leave a chat out of that list, or say your account has no encryption, and get what you type there on that browser. The chat says when a message went out unencrypted that way. Unlock before you write anything private on a new browser.
  - For an account whose keyring has no "fully upgraded" mark (every account made before this release, and an account that finished the old-keyring upgrade, whose keyring from the middle of the upgrade opens with the same code, until its recovery code is changed with `/encrypt new-recovery-code`, which makes a marked keyring), a server that withholds or rolls back your settings can make the question "Load old encryption data from the server?" appear on a new browser whenever it likes. If you press Accept there, in "Continue an unfinished encryption upgrade?", or in the "Encryption upgrade required" dialog of a made-up old keyring (also for a new account that the server presents as an old one; the dialog tells a new account to press Cancel), that browser takes what the server supplies (sessions, channel keys, an identity, contacts without "verified", "not encrypted" marks) and seals it for your other devices as the account's old data. A contact you verified earlier still shows as verified there, although the session came from the server.
  - A server that withholds your keyring makes a new browser offer first-time setup with a new recovery code. The prompt says not to continue if the account already has a code. Nothing else stops it.
  - A browser that started an upgrade believes its own note about it for 7 days. If another device finished the upgrade meanwhile and the server hides that, this one browser still reads old-format data in that week.
  - If you confirm the account-switch question on a lying server's word, the earlier account's saved data on that browser is removed. If you deleted your account on a page, the server's answer clears that browser even if the server did not really delete it.
  - The floor for each chat's session is only as new as the settings copy the server returns, and it is written only when the settings are saved (at an unlock or reconnect only once it fell 64 or more revisions behind) and kept 8 revisions behind on purpose, so it can lag the live session by every message since then. The record of used first messages is per browser; a new browser has none.
  - The hold for a channel whose key this browser lacks starts when a shared-key line arrives on the open page, and lasts 24 hours from the last one. After a reload it starts again with the next such line. A server that also keeps the other members' encrypted lines away from this browser leaves nothing to see.
- **Nick changes.**
  - A followed nick is not a proven one. Whoever can show your browser a nick change with your contact's user@host (the IRC server, your CryptIRC server), or answer a key request under a nick that was renamed from your contact, can make what you type to that nick be encrypted with your contact's keys. Nobody else can read it and nothing goes out in clear, but your contact does not get it, and the lock reads "encrypted". The chat says "seems to be" until a message proves it.
  - Followed nicks are remembered per browser, and a hold after an unproven nick change lives only in the open page. Another device or a new browser does not know them, and a reload drops such a hold (not the remembered links).
  - A nick whose link ended stays held until it proves itself or you decide; there is no time limit. At most 4 nicks per contact are followed on a nick change alone without ever being used; further ones are held. A browser keeps 200 such records.
  - After a flood of nick changes, each held chat needs one `/encrypt off <nick>` if you really want to write there in clear.
  - Messages that came with a refused encryption request from another identity are not kept: after `/encrypt on <nick>` that person has to send again. A request from the same identity under a followed nick still opens a chat of its own under that nick.
  - A `/encrypt peer-off` choice made on a 0.5.49 device carries no time, so only a message received live ends it.
  - CryptIRC can't check which IRC network a connection reaches. A nick with an encrypted chat on one of your connections is therefore asked about once on each of your other connections, also when it is someone else there. Until you answer, messages to that nick there are held, and its plain lines there are marked as not encrypted. A browser that was never unlocked does not know your encrypted chats yet (see the new-browser limits). An answer given while encryption is locked is kept on that browser only.
  - Changes to "Encrypt private messages" carry no version on the server: a change whose confirmation was lost can still undo the same value being set again elsewhere before that page reconnects.
  - Nicks that differ only by IRC's case rules (`[ ]` and `{ }`) count as one nick. On a network that says they are different nicks, a message to the look-alike is refused.
- **Session setup and replay.**
  - First contact with someone whose identity this account has never seen (under any nick or network): keys that arrive without the post-quantum part still give a chat without it, also between two 0.5.50 users, because whoever removes the post-quantum key can also remove the flag that would show their CryptIRC has it. Your first messages in that chat are then protected by the classic exchange only. It is no longer silent (the chat says so every time and the lock is marked), but it is not blocked.
  - The post-quantum question can have an honest cause: the contact has not unlocked encryption since updating.
  - A recorded key exchange that was never used can still be delivered within 30 days of its date.
  - The server still decides where a message sits in your history (time and order). For a message remembered before this update and not shown since, the first row that presents it becomes its row; a lying server can pick that row once. The record covers the last 1024 encrypted private messages of each browser. Lines in the overflow window (strangers beyond the conversation limit) are not remembered.
  - A device that was just opened (it learned of newer session states less than 90 seconds ago) and never showed a certain message can still be shown one old message of the current chat as new. A browser with no saved data has no floor of this kind.
  - Someone on the path can still make a chat setup fail by interfering, as they can by dropping lines. When you start a chat, the contact is still saved from their key answer at once.
  - The check "was this key exchange used in another chat" reads the server's copy for chats that are not loaded in the page. A lying server is covered only for loaded chats.
  - A page that cannot load the post-quantum code still accepts a setup without it, with the notice and the mark.
  - Someone with about 128 IRC nicks that each send a short line every 30 seconds can still make new long encrypted messages and compact key exchanges arrive as "incomplete" on a connection. A long encrypted message whose pieces stop arriving for 30 seconds can be pushed out by strangers' fragments once a connection's table is full (it used to be protected for 2 minutes); honest pieces are a few seconds apart.
  - Someone who has your public keys can still start four new encrypted chats with made-up identities every ten minutes and so keep strangers from starting one with you for that time; the chat says so, and starting a chat yourself still works.
  - Restart advice for a chat comes after three failed lines in a row; a contact whose more than 2000 messages were really lost sees it on their third message.
- **Keys and devices.**
  - Safety phrase: with a contact on 0.5.49 or older you compare the 12-word phrase, which is as weak as before. Two updated people still see the 12-word phrase below the new one; compare the 26 words. The phrase covers the two identities, not the nick or the network. A first contact that nobody compares is still trusted on first use.
  - `/encrypt new-recovery-code` cannot take back what is already out. Someone who has your old code and a copy of the server's data from before the change still holds what was in that copy: your identity keys, your channel keys and the state of each chat at that moment (in each chat they lose the thread once you have sent again there). A server that kept every file it was ever sent, together with the old code, can still open everything stored up to the change. Identity keys and channel keys are not replaced by the change.
  - If someone with your old code could also change the server's data before the change, what they stored then (contacts marked as verified, chat settings, chat states, shared keys) is carried over as if your devices had stored it: nothing tells their records from yours. What reaches the server while the change runs is not carried over. If that is the worry, also run `/encrypt reset-identity` (ends every chat session), `/encrypt rotate` in each encrypted channel, and compare safety phrases again with `/encrypt verify <nick>`.
  - Your other devices learn of the change only from the server. A server that knows your old code can keep them on the old key by not telling them; whatever they store afterwards is then readable with the old code. Check each device after the change: it must ask for the new code, and `/encrypt fingerprint` must show the same number of recovery code changes as the device you made the change on.
  - An old recovery code that someone else knows stays dangerous if you type it again. On a new or signed-out browser, a lying server can serve the old keyring with the old data, and the old code opens them. And a server that knows the old code can make a keyring of its own that a browser follows if, and only if, you type the old code into the prompt that asks for the new one. Destroy the old code, and do not enter any code into "The recovery code of this account was changed" if you did not change it.
  - The server cannot check that whoever starts a change knows the current code; the app asks for it, but a program with your sign-in and an unlocked vault could skip that.
  - Devices where encrypted chats were not unlocked during the change (page closed, locked or still loading) lose what only they had stored under the old key: saved texts of older encrypted private messages and reactions to them, typed-line history of encrypted chats, the keys kept for messages that had not arrived yet (such a message cannot be opened there when it comes), and settings not yet sent to the server. A device that still has the texts hands them over while both are open. The browser that made the change is in the same position if its page is closed in the moment right after the change.
  - The page must stay open during the change: a few seconds for a normal account, a few minutes for a very large one. If the server hits a storage fault in the middle, the page says to keep both codes. Other pages that write in the moment of the change (also on an account changing its code for the first time) are refused with a misleading "this app version is out of date" text; they lock right after with the right one.
  - While the change runs, the page saves no settings. Accepting an encrypted chat or starting one in that moment says it could not be saved; try again after Done.
  - Weekly key replacement: the private halves of these keys are stored on the server, sealed with your encryption key. Deleting them helps only if the server really deletes them: a server that keeps old files (or a backup), plus a later leak of your encryption key, can still open such first messages. Within the window (up to 7 + 33 days after a key was published) nothing changed for chats set up without a one-time key. The post-quantum key is still shared by everyone who starts a chat with you that week.
  - Replacement and deletion need a browser with encryption unlocked. An account used only through the terminal client, bots or MCP, or whose browsers stay locked, does not replace its keys. A 0.5.49 tab keeps the copies it has in memory until it is reloaded or locked.
  - A server that lists a prekey slot and never answers its lookup keeps old prekeys in sessions (it can keep the old encrypted blobs anyway). A slot that answers empty or corrupted no longer protects a session's copy of that key.
  - A chat setup that you did not accept for more than 33 days after the key was replaced can no longer be opened; the other person has to restart. A setup from a CryptIRC older than 0.5.46 that was made with a key replaced since cannot be opened either.
  - Sign-out without a connection: the server's entry for that browser stays until you sign in to that account on this browser again, or forget the browser from another device.
  - Vault passphrase: the rule is a floor, not a strength meter. Existing weak passphrases stay until you change them. The terminal client shows the refusal for a new vault but gives no advice about an existing weak one.
  - Changing the vault passphrase does not replace the vault's key: someone who has a copy of the server's files from before the change and the old passphrase (or guesses it) can open the vault data in that copy and in later copies of the data files. End-to-end encrypted chats of an account with a recovery code do not depend on the vault passphrase.
  - Auto-lock: the server learns that a browser is locked when the browser tells it; a browser that locked while it had no connection is covered from its next connection on. Someone at a locked browser with developer tools still has your sign-in: while your vault is unlocked they can read what the server keeps for you (saved IRC passwords, logs, settings), not your end-to-end encrypted chats. A browser locked this way shows as locked in `/encrypt devices`; any session of your account can lock a remembered browser (as it can forget one), and that browser then asks for your vault passphrase.
  - A page of 0.5.49, or of an earlier 0.5.50 build, that another session locked still reads "Could not reach the server … reload"; entering the vault passphrase on its vault screen does not lift the lock. Reloading into this version fixes it. An unlock whose tab is closed before the answer arrives can leave the server's lock lifted under a locked screen until a tab of this browser connects again more than a minute later; that needs the real passphrase to have just been typed on this browser.
  - A server that never answers the encryption settings request keeps encrypted chats waiting (nothing is sent in clear).
  - A session of your account with the vault unlocked can push old entries off the list of forgotten browsers by registering many browsers (30 a minute); such a browser's old saved copy still cannot open.
  - Out-of-order messages: a device that was not there when the later line arrived never had the key, and cannot open the late line (message keys never go to the server, by design). The kept keys stay on disk across a lock, sealed with your encryption key. A tab that handles a line more than 10 minutes after another tab opened it can no longer open it.
  - "Identity keys cannot be exported" is hardening only: a script running in the page could still fetch the sealed identity and open it while encryption is unlocked. Pinning the ML-KEM file does not protect against the server itself, which delivers both the page and the file. The version of one small package inside that file was not recorded when it was built; its header says so.
- **Shared-key channels.**
  - If you press **Send anyway** for an old key that a lying server gave to a new browser, you send with that key. The question says what the risk is. Browsers that were released by a member's message before this update stay released.
  - A member's message shows that a key is in use, not that it is the newest key. For a key made with this version, a new browser that was handed an older copy of your settings and the older key starts sending with that older key when someone still writes with it: a removed member who works together with the server, or a member who has not added the new key yet. The server cannot read what is then sent; holders of that older key can. To rule it out, add the key code a member gives you, or rotate the key.
  - Own nicks: a nick you took after the key was stored counts as yours on a new browser only once one of your updated devices has saved your settings since. And a server that reports a wrong nick to your other device as well can get that device's line counted as a member's. In both cases the server still cannot read what is sent.
  - A key code is only as good as where the key came from. If someone accepted old encryption data from a lying server (the question "Load old encryption data from the server?", or a forged upgrade), a key that server chose can travel on as a key code, and an account that adds it as a new key treats it as a key of the new kind.
  - While a changed key is unconfirmed on a browser, lines that open with it are shown there (as on a new browser). If the server made that key, it can show lines of its own in that channel on that browser, below the warning.
  - A browser that was shown a changed key refuses older keys for that channel from then on. If the changed key was not yours, rotate the key or add the key code on that browser to go on. A server can use this to block a channel on a browser (it cannot read or write there by doing so). A new browser or an older device that is shown such a key also writes its generation number into your settings; your updated devices are then blocked in the same way, not fooled.
  - A device or open tab on 0.5.49 or older still switches to any newer key without asking.
  - A browser that comes straight from 0.5.46 or older, on an account whose settings were never saved by 0.5.47 or later, takes the first key of the known generation it is given at its first load.
  - The sealed statement says who stored the record, not where the key came from: a key code that someone gives you and you enter is stored by your own action.
  - Only keys made or rotated with this version get the automatic start. A key first added on a 0.5.49 device of your account does not, also when you enter its code on an updated device later: rotate it, or add the code on an updated device first. A page that has not finished its storage upgrade, or that loaded old encryption data after the question, neither sets nor reads the mark: Send anyway there.
  - Your own messages are remembered for reading again after a reload only when your device's clock is within 20 minutes of the logged time. For other people's messages the logged time may now be up to an hour from the time sealed in the message, if this browser received the message at about the logged time.
  - A device or tab on 0.5.49 or older takes a key record with any key number. If such a device loads a record prepared with the highest number this version accepts, that channel's slot on that connection can no longer store a new key on any device (refused with a message, never sent in clear).
  - `/encrypt clock-reset` cannot know which messages this browser opened while its clock was ahead: one of them can be shown again as new within its hour after the reset. The question says so.
  - A server that keeps your newer settings from a device can still serve that device a key you removed, or an older key of a connection it never saw (as for any withheld change).
- **Clear text and commands.**
  - An unknown command typed in a chat that is not encrypted, or in the status window, still goes to the IRC server as a raw line (that is how `/stats`, `/lusers` and `/map` work). In an encrypted chat, a line that starts with a known IRC query word and has at most three more words is sent without a question, also after `/quote` or `/raw`; `/stats the door code` would go out. `/mode` goes out without a question when it is a target and mode letters with at most one name, mask, key or number per letter. `/op`, `/voice` and the like send the words after them as nicks without a question.
  - A line typed in the first moments after the page loads, before it knows which chats are encrypted, in a chat this browser has no record of as encrypted, is not uploaded, but its clear copy stays in this browser's input history.
  - What you type after a services or operator command goes to NickServ, ChanServ or the IRC server unencrypted, as always, also when you type it in the window of an encrypted chat.
  - The IRC operator panel and the channel-modes panel send what their forms build, as before.
  - Your CryptIRC server still keeps notes, tells and quotes unencrypted; the question says so.
  - The "NOT ENCRYPTED" mark in history has gaps. A browser that sees an encrypted chat for the first time marks an unencrypted row only if it was logged after an encrypted row of that chat that the browser has read; a page of history with only clear text gets its marks once an older page with an encrypted row is loaded. A channel that has a key but never had an encrypted line gives a new browser nothing to go by. A stretch of more than 30 days without any encrypted line is not bridged. Lines under your own nicks are never marked; in a private chat, only under the nick you use on that network now. An ordinary notice from a nick that is already on screen in a channel is not looked at again. A browser that did not see a time when encryption was off can mark the lines of that time (they were unencrypted, but the live view showed no mark). A lying CryptIRC server can date an unencrypted row before the chat's encryption; it then sits at that old date, unmarked.
  - The lines CryptIRC's own server writes into a chat window (WHOIS answers, "blocked" notices, delivery warnings, bot results) are shown as `-server-` and are not marked; a lying CryptIRC server can write `-server-` lines. It can also send the IRC events (part, quit, kick, mode) that make CryptIRC write its own status lines, with names and reasons it chooses.
  - Only the text of a draft is sealed. The name of the chat it belongs to is still stored in clear in the browser. A draft for an encrypted chat typed while encryption is locked is not kept across a reload.
- **Other clients.**
  - The server's list of protected chats is ordinary account data on the server. It guards against accidents by clients that cannot encrypt, not against the server itself or someone who can act as you from a signed-in page.
  - The server follows announced nick changes of a protected nick for 7 days and cannot tell who changed nick. So the terminal client, MCP and bots can also be refused for a nick that someone else took over meanwhile; browsers are not affected. A nick change the server never sees (no shared channel) is covered once a browser followed the nick and reported it.
  - A page still running 0.5.49 does not report. A chat it starts while "Encrypt private messages" is off is unknown to the guard until an updated page reports.
  - Perform commands: the IRC core repeats the commands it was given at the last connect when it reconnects by itself. CryptIRC now steps in at that moment and reconnects without a command whose target became encrypted since. That needs CryptIRC's web process to be running with your vault unlocked when the connection drops, and its corrected list has to reach the IRC core within the pause before the reconnect (2.5 seconds or more). Otherwise the command is sent once more. To be sure, remove the command under Perform in the network's settings, or use Disconnect and then Connect once.
  - Text sent to a service that passes it on (for example a ChanServ command that sets a topic) names no protected chat and is not caught.
  - The real name of a network is sent at every connect as saved. MCP cannot change it while the network is in or auto-joins an end-to-end encrypted channel, but a real name saved while it was not is shown when such a channel is joined later, also one MCP joins or adds to auto-join afterwards.
  - The server keeps up to 8 followed nicks per protected chat (one nick on one network). When a chat is full, it lets go first of nicks it saw someone leave, then of nicks reached after someone took over the contact's free nick, and keeps the nick the contact moved to itself. It cannot tell people apart: if someone else moved away from the contact's nick before the contact did, or the contact's first new nick quit unseen, the contact's next nick change counts as a takeover and can be pushed out by others taking the free nick over and over.
  - A long message is checked when it is queued: its later lines leave even if the chat became encrypted on another device in the seconds between.
- **Key requests.**
  - Your encryption identity is one per account, the same on every network. With "Encrypt private messages" on and PM protection off, anyone on IRC can ask for it with one request. That shows that you use CryptIRC, and lets them tell that your nicks on different networks, or before and after a nick change, belong to one account. To answer only people you know, turn on PM protection, or keep the account setting off and encrypt chats on purpose.
  - CTCP VERSION replies are unchanged, on purpose: they name CryptIRC and its version to anyone who asks.
  - Several accounts on your server together can still take three one-time keys each per day. Strangers on a few hosts can still use up the ten one-time keys a day that strangers share; later strangers that day get a chat set up without a one-time key, and are told so.
  - Someone with about seven or more different IRC hosts can still keep new strangers from reaching you. A request that arrives within 30 seconds of another stranger's is left unanswered; they see "didn't answer … try again later".
  - For people you neither know nor ever wrote to, the limit of 3 "wants to encrypt this chat" prompts a day per host stays. They are now told "busy" honestly.
  - With PM protection off, a key request through the server's HTTP route or from a CryptIRC page older than 0.5.47 names no network or nick, so it is not reported in the status window.
  - About eight or more IRC hosts flooding at once can still keep CryptIRC from recognising, for that minute, people you wrote to before the server last restarted (under PM protection).
  - Bot replies logged before 0.5.50 still count as you writing to that person. If you type exactly what your bot replied in the same conversation, that line does not count as you writing to them. A copy of a bot reply whose original has left the newest 200 lines of that conversation does count.
  - With PM protection on, other accounts of your server together get two looks a minute into your history. So for that minute, someone on your server whom you wrote to only before the server last restarted may be refused (they can retry). With PM protection off, the same can make the "🔑 … asked for your encryption keys" line appear for such a contact.
  - IRC contacts who share one host (for example all users of another CryptIRC server without per-user cloaks) share two history looks a minute. After a restart, a third such contact asking in the same minute is refused until it retries.
  - Someone on your server whom you know only because you wrote to them is not recognised while your vault is locked (as on IRC).
  - An account that keeps PM protection off but has not unlocked once since this update (with saved preferences) counts as having it on, for people on its own server too, until its first unlock.
  - Pages older than 0.5.47 (no network in the request) get no keys of an account on your server while that account has PM protection on anywhere, contacts included.
  - A reply-in-clear check from a page of 0.5.27 to 0.5.46 by someone your PM protection treats as a stranger is answered as for any IRC user, so that page may reply to you in clear, as anyone on IRC can.
  - "More than one possible match" still appears when two accounts of your server hold the same nick on what counts as the same network. On one IRC network that needs a split; the request is then refused, as before.
  - How long the server takes to answer is not made uniform: a key request about an account of your server can take a little longer (a look into its history).
  - With an IRC server's clock off by more than a minute, key requests in the two minutes after each connect are not answered (the other side can retry).
  - A key-exchange line whose time tag is more than 7 days old has its tag ignored, as every log line does, so it is treated as current: a bouncer that plays back a request older than a week, outside a batch, in the two minutes after connecting could get it answered, under the usual PM protection and budgets.
  - The daily limits on one-time keys and prompts start again when the CryptIRC server restarts.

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
- **PM protection now also hides you from strangers' encryption requests.** With PM protection on, your CryptIRC no longer answers an encryption key request from someone PM protection treats as a stranger (not on your allow list): no keys, no "busy" or "encryption off" answer, nothing at all, so to them you look like an ordinary IRC user (corrected in 0.5.50, see above: CTCP VERSION and the automatic reply still name CryptIRC). The request never counts as their one allowed first message. People on your allow list, contacts you already have an encrypted chat with, and people you wrote to are answered as before. When you start encryption yourself (`/encrypt on <nick>`) with protection on, that person is put on your allow list (you are told; `/pmremove <nick>` undoes it), so their answer and replies reach you. The person asking is told "<nick> didn't answer the encryption request: they may not use CryptIRC…", their message is held and their draft kept, never sent unencrypted. With PM protection off nothing changes.
- **Shared-key channel history stays readable.** A shared-key message you had already seen (or sent) was hidden as "already received on this device" the next time the page reloaded or the server restarted, and after an hour as too old. Your browser now remembers each logged message it has shown (its server log id, logged time and exact ciphertext, as a digest; with a per-conversation quota), so the same history row opens again; a copy of a message under another log id or with another logged time is still refused, and so is a message whose logged time is far from the time sealed in it (changed in 0.5.50, see above).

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
- **A server can no longer turn your encrypted private chats into plain text.** (Corrected in 0.5.50, see above.) Your encryption choices are stored sealed with your own keys, so a forged "they keep encryption off" is ignored for chats you encrypted. If a contact really turns encryption off, CryptIRC asks you before anything is sent unencrypted; `/encrypt peer-off <nick>` confirms it. Old open tabs can't create permanent "send unencrypted" marks, and a locked device's outdated "encryption off" can't be used against you.
- **Long encrypted messages:** the pieces of a long message are numbered and sealed together, so nobody in the middle can cut, reorder or swap them. A piece that arrives alone shows "part 1 of 2". Older CryptIRC can't read long messages from this version, and long messages from older versions show as separate lines.
- **Encrypted chats show more:** the safety phrase appears in the "now encrypted" line, and you are told when a chat has no post-quantum protection, when a contact's one-time key was missing, or when a message went out without encryption.
- **Shared-key channels:** a new or cleared browser holds sending in an encrypted channel until a member's live message opens with that key, or you press **Send anyway** once (it stops a server from handing you an old key on its own; it can't stop a removed member who works with the server, so rotate or re-share the key for that) (changed in 0.5.50, see above). New keys are tied to the connection they are added on; `/encrypt scope #channel` ties an older key to one connection.
- **Replayed key exchanges are refused:** new chat setups carry a signed date and anything older than 30 days is refused, as are setups already used before, also during a simultaneous start and across reconnects. Shared channel keys can't be rolled back on devices that already know a newer one; replay receipts have per-sender quotas.
- **Clear text in encrypted chats:** lookups (`/gif`, `/w`, `/wiki` and similar) ask before your search goes to an outside service. In encrypted channels a topic with text and `/setname` ask first, and kick, part and quit reasons are not sent. `/away` with a message asks first when people in your encrypted chats would see it.
- **Remembered browsers:** "remember encryption" now needs your recovery code once, and forgetting a browser is enforced by the server, so a forgotten browser can't open its saved key again even with developer tools. Browsers that remember encryption today ask for the recovery code once after this update. `/encrypt devices` lists them.
- **Vault:** accounts still on the old keyring upgrade with their recovery code at the next unlock. Accounts that shared the old vault master key get their own key at the next unlock (slower once, crash-safe, keeps a backup until it finishes). Vault records are bound to their slot. Unlocking over plain `http://` asks once per browser. Installers never roll back automatically below 0.5.31 once data was converted.
- **Key requests from other CryptIRC servers** are budgeted per requester, with a larger cap per host, and can't lock you out, drain your one-time keys or use up your own new-chat allowance on the IRC server. Restarting an encrypted chat with a contact works right away, and people who share one CryptIRC server no longer block each other's key requests.
- **A busy browser no longer loses encrypted chat setup.** The server used to drop, without a word, anything a browser sent beyond 40 commands a second; setting up an encrypted chat sometimes lost the first line of its key exchange, and the first message never opened. Such commands now wait a moment instead. If a contact's key exchange ever stays incomplete, CryptIRC says the chat needs a restart and sends them the fixed "restart" steps.

## v0.5.46 (December 2026)

Security release: a full multi-model audit of CryptIRC's encryption, server, IRC core, terminal app and installers, with every fix tested on a private IRC testnet.

- **Post-quantum encryption for new chats.** Private chats now start with PQXDH (Signal's post-quantum key agreement, ML-KEM-768 plus X3DH) when both sides support it. Older apps and CryptIRC servers without it keep working with classic X3DH, and you are warned if a server quietly strips the post-quantum part.
- **Encrypted chats follow nick changes.** When a contact goes from bob to bob|away and back, the chat keeps the same encryption instead of breaking, but only when the nick change is proven (the IRC server announced it, or the message opens with that chat's keys) (changed in 0.5.50, see above). A different person who takes the nick is treated as a stranger.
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
- If someone turns encryption off while you still had an encrypted chat with them, your next message is stopped before it goes out and sent again normally by itself (on another CryptIRC server, their CryptIRC tells yours to switch) (changed in 0.5.50, see above). You see one short line explaining why; they see nothing about encryption. When they turn it back on, their next encrypted message switches you back automatically.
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
- `/encrypt verify` now shows the contact's `v2:` fingerprint when no pin exists. It also shows a safety phrase covering both identity keys of both sides. The earlier DH-key-only phrase and fingerprint still appear, labelled as what earlier releases show (changed in 0.5.50, see above).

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
