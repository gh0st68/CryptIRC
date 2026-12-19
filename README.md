<p align="center">
  <img src="branding/cryptirc-mark.svg" width="72" height="72" alt="CryptIRC logo">
</p>

<h1 align="center">CryptIRC</h1>

<p align="center"><strong>IRC that stays connected.</strong><br>Self-hosted. Encrypted history. All your devices.</p>

<p align="center">
  <a href="https://cryptirc.com/news/"><img src="https://img.shields.io/badge/version-0.5.55-00b894?style=flat-square" alt="Version 0.5.55"></a>
  <a href="#post-quantum-encrypted-private-messages"><img src="https://img.shields.io/badge/E2E-post--quantum%20PQXDH-6c5ce7?style=flat-square" alt="Post-quantum end-to-end encryption (PQXDH)"></a>
  <img src="https://img.shields.io/badge/server-Linux-5a7085?style=flat-square" alt="Linux server">
  <img src="https://img.shields.io/badge/client-desktop%20%C2%B7%20mobile%20%C2%B7%20terminal-5a7085?style=flat-square" alt="Desktop, mobile, and terminal clients">
</p>

<p align="center">
  <a href="https://client.twistednet.org/cryptirc/"><strong>Open the free hosted client</strong></a> &nbsp;·&nbsp;
  <a href="#get-started">Install on Linux</a> &nbsp;·&nbsp;
  <a href="https://github.com/gh0st68/CryptIRC/releases/latest">Download an app</a> &nbsp;·&nbsp;
  <a href="https://cryptirc.com/">Website</a> &nbsp;·&nbsp;
  <a href="https://gh0st68.github.io/CryptIRC/">Theme gallery</a>
</p>

CryptIRC keeps your IRC networks connected on your server while you move between devices. Catch up on encrypted history, join the conversation from a browser or app, and make the interface your own.

<a id="quick-start"></a>
<a id="deployment"></a>

## Get started

### Use the free hosted client

Open [client.twistednet.org/cryptirc](https://client.twistednet.org/cryptirc/) and create an account. You can add TwistedNET or other IRC networks from the same browser client.

### Install on your own Linux server

On Debian 12 or Ubuntu 22.04 or later, run the interactive installer.

```bash
git clone https://github.com/gh0st68/CryptIRC.git
cd CryptIRC
sudo bash deploy/deploy.sh
```

On Arch Linux, run `sudo bash deploy/deploy-arch.sh` from the same checkout.

The installer sets up both Rust services, Caddy, and systemd. It walks you through HTTPS, registration, and creating your first account. Email setup is optional. The web service and IRC daemon run separately, so routine web updates can keep IRC connections open.

See the [installation guide](INSTALL.md) for requirements and manual setup, or follow the [web install and update guide](https://cryptirc.com/install/). The [deployment guide](deploy/README.md) covers prebuilt binaries and service updates.

<a id="post-quantum-encrypted-private-messages"></a>
<h3 align="center">🛡️ Post-quantum encrypted private messages</h3>

<p align="center">
  <img src="https://img.shields.io/badge/handshake-PQXDH-6c5ce7?style=for-the-badge" alt="Handshake: PQXDH">
  <img src="https://img.shields.io/badge/post--quantum-ML--KEM--768-0984e3?style=for-the-badge" alt="Post-quantum: ML-KEM-768">
  <img src="https://img.shields.io/badge/messages-Double%20Ratchet-00b894?style=for-the-badge" alt="Messages: Double Ratchet">
</p>

Chats start with **PQXDH**, the post-quantum handshake Signal uses: every new chat mixes an **ML-KEM-768** (FIPS 203) secret into the classic X3DH key agreement, so conversations recorded today stay sealed even if someone builds a quantum computer later. No more *harvest now, decrypt later*.

<table>
<tr>
<td width="50%" valign="top">🔀 <strong>Hybrid by design</strong><br>The session key needs both the classic P-256 exchange <em>and</em> ML-KEM-768. Breaking one of them isn't enough.</td>
<td width="50%" valign="top">✍️ <strong>Signed, not swappable</strong><br>Your identity key signs the post-quantum prekey, and the first message's signed header covers the post-quantum data. If it goes missing on the way from someone whose CryptIRC supports it, nothing is set up until you choose, and a chat without it is marked.</td>
</tr>
<tr>
<td width="50%" valign="top">🌐 <strong>Works across servers</strong><br>Key bundles travel between CryptIRC servers as hidden CTCP messages on any IRC network, with no server module, once you run <code>/encrypt on &lt;nick&gt;</code>. Nobody is probed by itself.</td>
<td width="50%" valign="top">🔍 <strong>Audited</strong><br>Independent audits of the end-to-end encryption found 40 issues before 0.5.47 (all fixed, a few with a stated limit, and re-audited) and 64 more in 0.5.49, then a second audit of the 0.5.50 release candidate confirmed 59 more. All of them were worked on in 0.5.50; what can only be partly fixed is listed as known limits in the changelog. Every release is tested live on 8 IRC server setups: UnrealIRCd, InspIRCd, Ergo, ircd-ratbox, Bahamut and Solanum.</td>
</tr>
<tr>
<td width="50%" valign="top">🔒 <strong>No silent downgrade</strong><br>Your encryption choices are sealed with your own keys, so a forged "they keep encryption off" can't turn an encrypted chat back into plain text. An encrypted message is never sent again unencrypted by itself: CryptIRC asks first. A replayed key exchange is refused, and a replayed message shows as a copy, not as a new message.</td>
<td width="50%" valign="top">🧩 <strong>Long messages, no floods</strong><br>A long message is encrypted once and split over as few IRC lines as fit, sealed together so nobody can cut or swap the pieces. Every line is paced to the IRC server's flood rules, so you don't get disconnected.</td>
</tr>
<tr>
<td width="50%" valign="top">🙈 <strong>No answer for strangers</strong><br>With PM protection on, strangers' encryption requests get no answer at all: no keys, no "busy". (CTCP VERSION is still answered, like on any IRC client.)</td>
<td width="50%" valign="top">⏱️ <strong>Fast setup you can see</strong><br>Between up-to-date CryptIRC apps the key exchange is packed tighter (5 IRC lines instead of 7, same keys and checks), and a progress bar shows how far setup is.</td>
</tr>
<tr>
<td width="50%" valign="top">🧭 <strong>A new browser asks first</strong><br>A new or signed-out browser has only your recovery code. It no longer takes the server's word for the rest: it shows what it loaded, and asks before it uses old-format data, old settings or no settings at all. Unlock it before you write anything private.</td>
<td width="50%" valign="top">🗝️ <strong>Keys that renew</strong><br>The keys others use to start a chat with you are replaced every week, and the old ones are deleted after 33 days. <code>/encrypt new-recovery-code</code> gives the account a new recovery code and storage key. The safety phrase you compare has 26 words, 13 from each side.</td>
</tr>
<tr>
<td width="50%" valign="top">🔁 <strong>Nick changes stay encrypted</strong><br>A chat follows a contact to a new nick, encrypted with their keys. Only an encrypted message proves it is them, and when the link ends the nick is held: nothing goes to it in clear until it proves itself or you decide.</td>
<td width="50%" valign="top">🚫 <strong>Nothing by the side door</strong><br>In an encrypted chat, a mistyped command or one whose text would go out unencrypted asks first (commands to services and operator commands excepted), unencrypted lines are marked live and in history, and the terminal client, MCP and bots (which can't encrypt) are kept out of encrypted chats.</td>
</tr>
</table>

<details>
<summary><strong>How a post-quantum chat starts</strong></summary>

```mermaid
sequenceDiagram
    autonumber
    participant A as You (CryptIRC)
    participant N as Servers and IRC network
    participant B as Contact (CryptIRC)
    B->>N: Publish key bundle: identity key, signed prekey,<br/>signed ML-KEM-768 prekey, one-time prekeys
    A->>N: Ask for the contact's bundle
    N->>A: Bundle (as hidden CTCP lines if they use another CryptIRC server)
    Note over A: Check the signatures<br/>P-256 X3DH + ML-KEM-768 encapsulation
    A->>B: First message + ML-KEM ciphertext in a signed, dated header
    Note over B: Decapsulate: the same shared secret
    A-->>B: Double Ratchet for every message after that
```

</details>

<p align="center">
  <img src="screenshots/chat-reactions.webp" width="960" alt="CryptIRC on desktop and mobile showing likes, hearts, and laughs in the same IRC channel">
</p>

<p align="center">
  <a href="screenshots/desktop.png">Desktop screenshot</a> &nbsp;·&nbsp;
  <a href="screenshots/mobile.png">Mobile screenshot</a>
</p>

Reactions work on any IRC network with no server module: they go out as a normal line other IRC users can read (`* alice hearted bob's "pizza tonight?"`), and CryptIRC shows them on the right message. In encrypted chats they are sent encrypted.

<details>
<summary>Watch a heart reaction on mobile</summary>

<p align="center">
  <img src="screenshots/mobile-reactions.gif" width="320" alt="A tap on a message opens the action menu, and choosing Heart adds a heart beneath the message">
</p>

</details>

**[Get started](#get-started)** · **[Clients](#clients)** · **[Features](#features)** · **[Privacy](#privacy-and-encryption)** · **[CryptIRC MCP](#cryptirc-mcp)** · **[Translation](#translation)** · **[Passkeys](#passkey-sign-in)** · **[Commands](#commands-and-shortcuts)** · **[Configuration](#configuration)**

## CryptIRC MCP

**Give your AI client real IRC tools.** CryptIRC ships a built-in Model Context Protocol (MCP) server that connects your AI client to the IRC account you already use. Ask it to find an old message, join a channel, or run a moderation command without leaving your AI session. Its actions appear in your regular CryptIRC client, and your existing IRC permissions apply.

| Ask your AI client to… | What CryptIRC can do |
| --- | --- |
| “Show my connected networks and who's in `#dev`.” | List connections, channels, topics, and members. |
| “Find the messages in `#support` that mention the upgrade.” | Read and search IRC history while your vault is unlocked. |
| “Join `#dev` and send a message that I'm here.” | Join and leave channels. Send channel messages, DMs, notices, and IRC actions. |
| “Set the topic in `#dev` to today's release.” | Run raw IRC commands, including network-specific verbs such as `SAMODE` and IRCv3 message tags. The IRC server applies your existing permissions. |
| “Show what's in my CryptIRC notepad.” | Read and update your notepad while the vault is unlocked. |
| “Change this network’s quit message and turn on Do Not Disturb.” | Edit connection settings through `irc_network`, and manage synced preferences, notifications, and bots through `cryptirc_settings`. The same settings tool supports server and link-preview settings for CryptIRC administrators. Appearance has its own tool. |

Network credentials are write-only. Supply replacements or clear saved credentials when switching the server, port, or TLS policy. Use the CryptIRC app for messages in end-to-end encrypted conversations: MCP cannot encrypt, so it is refused for every chat and channel your browser treats as encrypted, and it cannot save a perform command that would write into one. Keep your MCP token private and revoke it in Profile when you stop using it.

### Connect your AI client

1. In CryptIRC, open **Settings → Profile → MCP access**. Confirm your current login password and create a token.
2. Add a **Streamable HTTP** MCP server in your AI client. Use the URL from Profile, such as `https://irc.example.com/cryptirc/mcp`, and set the `Authorization` header to `Bearer <token>`.
3. Start with **“Use CryptIRC to list my networks and joined channels.”**

<details>
<summary>Connect from the Codex CLI</summary>

Set the token as the environment variable `CRYPTIRC_MCP_TOKEN` before starting Codex. Run this with your server URL, restart your Codex session, and type `/mcp` to check the connection.

```bash
codex mcp add cryptirc --url https://irc.example.com/cryptirc/mcp \
  --bearer-token-env-var CRYPTIRC_MCP_TOKEN
```

</details>

The eleven tools operate within the account that issued the token. Each account has one active token, managed from Profile. Replacing or revoking it takes effect immediately. Web sign-out leaves the integration available. Use the CryptIRC app to unlock the vault, access the password safe, send end-to-end encrypted messages, or apply mIRC color codes to a topic. Removing a network through MCP also removes its saved history.

An `accepted` response to a raw command means CryptIRC accepted it for dispatch. Check the server status or re-read the channel state to confirm the IRC server applied the change.

## Translation

Read IRC in your preferred language. Translate a message, website preview title and description, or X/Twitter post in place. The original text and links are still available. Enable automatic translation for new incoming content, or choose **Translate** when you need it.

1. Open **Settings → Translation**. Select your reading language and choose **Google Cloud Translation** or a provider from the **Bots** lineup.
2. Save your provider credential, check the setup with **Test provider**, and enable translation. Google Cloud Translation Basic uses its own API key. LLM credentials are shared with Bots and encrypted in your vault. Translation works with the chatbot disabled.
3. Use a channel or DM's **Translation…** menu to override incoming behavior or translate outgoing chat as you send. Pick a language for either type of conversation, or let a DM match the language of the other person's latest message. If the provider fails, the draft stays in the composer.

Your provider receives the text selected for translation. Automatic translation is disabled in end-to-end encrypted conversations. To translate encrypted text manually, confirm before sharing it with the provider. Reading and chat preferences are saved on the device. Translated text is kept in the open tab.

## Passkey sign-in

Use your device or a compatible security key to sign in. In **Settings → Profile → Passkeys**, name the passkey, confirm your login password, and follow your authenticator's prompt. Next time, choose **Sign In with a Passkey**. You can add or remove passkeys in Profile, and your login password remains available. Your IRC vault keeps its separate passphrase. Account recovery via password reset removes enrolled passkeys.

For self-hosters, MCP token setup and passkeys use the canonical HTTPS URL configured in `CRYPTIRC_BASE_URL`. Local development can use `http://localhost` with the configured port.

<a id="available-everywhere"></a>
<a id="terminal-client"></a>
<a id="️-terminal-client"></a>

## Clients

| Where you chat | How to use it |
| --- | --- |
| **Browser** | Open the [hosted client](https://client.twistednet.org/cryptirc), or your own CryptIRC instance. |
| **Windows** | Download the [desktop installer](https://github.com/gh0st68/CryptIRC/releases/latest). |
| **macOS** | Download the [Mac archive](https://github.com/gh0st68/CryptIRC/releases/latest), extract it, and move the app to Applications. Intel and Apple Silicon builds are available. |
| **Linux desktop** | Download the [AppImage](https://github.com/gh0st68/CryptIRC/releases/latest), make it executable, and run it. |
| **Android** | Open the client in a compatible browser and choose **Add to Home Screen** or **Install app**. |
| **iPhone / iPad** | Open the client in Safari, then choose **Share → Add to Home Screen**. |
| **Terminal / SSH / tmux** | Build and run [cryptirc-tui](tui/README.md). It can share an account with the web client. |

Desktop releases support 64-bit Windows, macOS 13 or newer (Intel / Apple Silicon), and Linux. The desktop app does not download or install updates automatically. Obtain new versions manually through a release channel you trust; the GitHub feed configuration is not a publisher-signature policy.

<details>
<summary><strong>See terminal previews</strong></summary>

The terminal client includes a network and channel list, wrapped scrollback, a member list, mouse support, and tab completion. It has **52 terminal themes**, switchable with `/theme`.

<p align="center">
  <img src="screenshots/terminal.png" width="900" alt="cryptirc-tui with a buffer list, conversation, and member list">
</p>

```bash
cd tui
cargo build --release
./target/release/cryptirc-tui -s https://your.server/cryptirc -u yournick
```

<p align="center">
  <img src="screenshots/terminal-themes.png" width="900" alt="Four terminal themes: Dracula, Nord, Catppuccin Mocha, and Phosphor Amber">
</p>

[Terminal setup, commands, and key bindings →](tui/README.md)

</details>

<a id="key-features"></a>

## Features

| | What you get |
| --- | --- |
| **Stay connected** | Multiple IRC networks, encrypted history, reconnect handling, and a separate IRC daemon that survives routine web-server updates. |
| **Pick up anywhere** | Desktop apps, an installable mobile PWA, a terminal client, synced preferences, favorites, and unread markers. |
| **Follow the conversation** | Unified Messages inbox, searchable history, Notices with message jumps, push alerts, custom highlights, mutes, and quiet hours. |
| **Make it yours** | 257 themes, including 64 animated themes and classic IRC client skins, 140 font choices, editable palettes, backgrounds, and resizable columns. |
| **Share more** | Inline images, video and audio, a GIF picker, link previews, file uploads, text / HTML / Markdown pastes, and a URL shortener. |
| **Use familiar IRC tools** | SASL PLAIN/EXTERNAL, IRCv3 capabilities, nick monitoring, channel modes, moderation tools, and slash-command completion. |

### Your IRC, your look

Choose from **257 themes**, with 193 static and 64 animated designs. Static designs include Witness Mark, Sluice Gate, and Gauge Needle, each with an original pattern and palette. There are also classic IRC skins, illustrated backgrounds, and quieter minimal palettes.

Customize a theme into your own saved copy, adjust fonts and column widths, or add a background image with opacity, blur, dim, and tiling controls. Mobile theme and layout overrides let your phone have its own setup. Optional desktop pets add a little company, with motion controls for quieter sessions.

<p align="center">
  <a href="https://gh0st68.github.io/CryptIRC/"><img src="screenshots/theme-gallery.png" width="900" alt="CryptIRC theme gallery with searchable palette previews"></a>
</p>

[Browse the theme gallery →](https://gh0st68.github.io/CryptIRC/)

### Optional AI and bots

Connect a supported AI provider or an OpenAI-compatible endpoint for channel, DM, or private `/ai` conversations. Opt-in context and bounded IRC actions let the assistant work with your channels; provider requests go to the service you configure.

The server also includes **19 bots** for weather, lookups, quotes, seen records, offline tells, notes, and other utilities. Bot controls include triggers, access rules, cooldowns, and per-channel settings. Channel protection adds auto-op/voice, flood controls, and word filtering.

<details>
<summary><strong>Detailed IRC, interface, and admin features</strong></summary>

#### IRC and IRCv3
- IRC support — channels, DMs, modes, kicks, bans, CTCP, the works
- **IRCv3 capabilities** (17 user-toggleable): away-notify, account-notify, extended-join, server-time, multi-prefix, cap-notify, message-tags, batch, echo-message, invite-notify, setname, account-tag, userhost-in-names, chghost, labeled-response, typing indicators, standard-replies (plus SASL, negotiated separately; nick MONITOR is a separate feature)
- **IRCv3 CAP toggle** — enable/disable individual capabilities per network in settings
- **SASL PLAIN & EXTERNAL** authentication
- Multi-network support — connect to multiple networks simultaneously
- **Nick monitoring** — track when users come online/offline with push notifications
- **KeepNick** — irssi-style nick keeper with ISON polling, QUIT/NICK event detection, and auto-reclaim
- **Auto-identify** — automatically send NickServ IDENTIFY on connect (encrypted credential storage)
- **Auto-rejoin on kick** — automatically rejoin channels after being kicked (with saved channel keys)
- **Channel key manager** — store and auto-send channel keys (+k) when joining
- **Multi-device sync** — messages you send on one device appear on all your other devices
- **Typing indicators** — see when someone is typing (IRCv3 draft/typing)
- **Server-time** — accurate timestamps from the IRC server
- **ZNC playback detection** — detects and batches ZNC buffer playback with summary markers
- **Self-signed cert detection** — popup warning with one-click fix for ZNC/bouncer TLS errors
- **Status message condensing** — Lounge-style grouped join/part/quit (Show All / Condense / Hide)
- Configurable join/part/quit message filtering
- **Infinite scroll** — load older messages from encrypted server logs on demand

#### Chat and interface
- **Lounge-style layout** — clean input bar, grouped nick list, collapsible panels
- **Mobile-first PWA** — installable on iOS/Android with swipe gestures and safe-area support
- **iOS PWA keyboard handling** — adapts to the iOS keyboard and accessory bar
- **Collapsible panels** — sidebar and nick list collapse on desktop with persistent state
- **Nick list grouped by role** — Owners, Admins, Operators, Half-Ops, Voiced, Users
- **Nick context menu** — whois, query, slap, monitor, notes, kick/ban/voice/op based on power level
- **Clickable nicks in messages** — nick mentions in chat text are colored and clickable
- **Smart tab completion** — prioritizes most recent speakers, with Tab cycling
- **@nick autocomplete** — type `@` to search and insert channel nicks
- **#channel autocomplete** — type `#` to autocomplete channel names
- **Inline media previews** — images, videos (.mp4/.webm/.mov), YouTube rich cards with title/author
- **Inline audio player** — .mp3, .ogg, .flac, .wav, .m4a, .aac, .opus with playback controls
- **GIF picker** — type `/gif <search>` (or `/giphy`) for a smooth in-line grid of results, navigable by tap or arrow keys + Enter. Powered by **Giphy or Tenor** — the admin picks the provider and can set a shared key so it works for everyone with no setup, or each user can supply their own
- **Image lightbox** — click to zoom, scroll wheel zoom, pinch-to-zoom on mobile, pan when zoomed
- **Link previews** — server-side metadata fetcher with admin whitelist (SSRF protected)
- **X post previews (optional, off by default)** — rich cards for X/Twitter links: author, text, exact counts, photo galleries, video/GIF after Play, one quoted post, optional published threads. Public unencrypted channels load them automatically; encrypted messages, DMs and unknown contexts stay click-to-load, and disclosure choices stay on the device. No preview provider is contacted until the operator enables one; until then X links behave exactly as before (the generic link preview) — see [X post previews](INSTALL.md#x-post-previews-optional)
- **Pastebin** — share text snippets with password protection and expiration
- **URL shortener** — built-in `/shorten` command creates short redirect URLs with interstitial page
- **Smart paste** — paste multi-line text and it auto-offers "send as pastebin?" instead of flooding
- **Split view** — view two channels side by side on desktop (`/split`)
- **Read markers** — "new messages since you were away" divider line in channels
- **User notes** — attach private notes to any nick (right-click menu or `/note`)
- **Seen database** — `/seen nick` tracks last message time and channel
- **Channel stats dashboard** — most active users with bar chart (`/stats`)
- **ASCII art generator** — `/ascii text` sends block-letter art to channel
- **Urban Dictionary** — `/ud word` looks up and sends definitions
- **DND mode** — Do Not Disturb with scheduled quiet hours (`/dnd`)
- **Encrypted notepad** — private auto-saving notes, encrypted with vault key
- **mIRC color formatting** — Ctrl+K color picker, Ctrl+B/U/I/O for bold/underline/italic/reset
- **Topic bar** with mIRC color rendering and edit/copy/view menu
- **Emoji picker** with colon autocomplete (`:wave:` style)
- **Slash command autocomplete** — type `/` to see all 100+ commands
- **Search** — search messages in current channel with highlighted results
- **File uploads** — drag-and-drop or paperclip, with automatic metadata stripping for images, video, and audio (configurable max size from admin panel)
- **My Uploads panel** — view, manage, and delete your uploaded files
- **Desktop and mobile notifications** — background Web Push, foreground alerts, per-conversation mutes, and Do Not Disturb
- **Smart unread badges** — gray for regular messages, red for mentions and DMs
- **Notices panel** — mentions and unread PMs, with links to the matching message
- **Custom highlight words** — tag-based UI to add/remove trigger words for notifications
- **Synced preferences** — themes, favorites, unread markers, notices, notes, and saved keys
- **Network drag-and-drop** — reorder networks with all their channels (desktop drag + mobile hold-to-drag)
- **Channel drag-and-drop** — reorder channels within a network
- **Favorites filter** — funnel icon filter bar to show only favorited channels
- **Messages inbox** — an optional pinned tab at the top of the sidebar that gathers every DM from all your networks into one unified inbox, iMessage-style (toggle in Appearance ▸ Messages tab)
- **Encryption indicators** — SVG lock/unlock icons on every channel and DM in the sidebar
- **Mobile lag indicator** — ping time shown next to channel name in topbar
- **SVG icon settings menu** — clean Lucide-style line icons, scrollable on small screens
- **Standalone security panel** — vault auto-lock, message expiry, rate limit, PM blocking, spellcheck, link previews
- **140 font choices** — monospace, sans-serif, serif, display, and cursive/handwriting, mostly from Google Fonts
- **Clear all data** — one-click deletion of logs, notepad, and pastes with confirmation

#### Administration
- **Admin panel** — user management, live stats (total / online), registration settings
- **GIF Picker settings** — choose the provider (**Giphy** or **Tenor**), the mode (Off / per-user own-key / shared server key), and store the server-held Giphy + Tenor API keys (never exposed to users)
- **Max upload size** — admin-set per-file upload cap (1–500 MB)
- **Link preview controls** — pick a mode (Off / Whitelist approved-domains-only / All HTTPS links, with private IPs blocked) plus the domain whitelist
- **Registration modes** — open, invite-code, or closed (persists across reboots)
- **User management** — add, approve, disable, delete, set email, toggle upload permission (admin rights are granted on the server with `sudo bash makeadmin.sh <user>`)
- **All admin settings persist** to disk with mutex protection (survives server restarts)

</details>

<a id="encryption--security"></a>

## Privacy and encryption

CryptIRC provides encryption for stored data and optional end-to-end protection for conversations. These protect different parts of the system.

| Protection | Scope |
| --- | --- |
| **Encrypted storage** | Per-user vaults protect chat logs, saved IRC credentials, and private notes with AES-256-GCM. Argon2id protects the vault master key. |
| **End-to-end encrypted DMs** | Opt-in. Signal Protocol encryption: chats start with post-quantum **PQXDH** (ML-KEM-768 + X3DH) when both sides support it, classic X3DH with older apps, then the Double Ratchet. Works between CryptIRC servers on any IRC network (keys travel as hidden CTCP lines; no server module). Start one with `/encrypt on <nick>`. Reactions in encrypted chats are encrypted too. You compare a contact with a 26-word safety phrase (`/encrypt verify <nick>`). |
| **Shared channel encryption** | Optional AES-256-GCM encryption uses a shared channel key. |
| **IRC connection security** | TLS and SASL PLAIN/EXTERNAL support, with client certificate management and a guard against sending SASL PLAIN over an unencrypted connection. |
| **Account controls** | Vault locking, configurable auto-lock, session revocation, revocable remembered browsers, PM blocking and PM protection, and administrative account controls. |

**Long encrypted messages.** An encrypted message that does not fit one IRC line is encrypted once and its ciphertext is split over as few lines as fit (wire format "f1": `<prefix>~f1.<id>.<index>.<count>.<base64url>`; the message id and the number of lines are sealed into the encryption, so a missing, swapped or foreign line makes the message fail or show as incomplete, never in part). The CryptIRC server joins the lines back into one message and sizes them for the `user@host` the IRC server shows for you once it has learned it. The chat lines you send (long or short, encrypted or not, reactions, key exchange) go at the pace the IRC server allows (byte-based fake lag on UnrealIRCd, Bahamut and any server CryptIRC does not recognise; line-based on ircd-ratbox, Solanum, InspIRCd and Ergo), so quick or long messages no longer cause flood disconnects. On byte-paced networks a long message takes about a minute per 3000 characters; it shows "sending… k of n parts" meanwhile, and only later lines on the same network wait for it. One encrypted message is at most 64 IRC lines (about 12–20 KB of text, depending on nick, channel name and address length). CryptIRC 0.5.48 and older cannot read this compact format. CryptIRC learns from each contact's own encrypted messages whether they run an older version and then sends them long messages in the older format they can read (only messages that open with that contact's keys count, so nobody can force two up-to-date users onto it). Until it knows, an older version shows each line as an encrypted message it could not open, never as text. One-line messages work with every version, and long messages from older versions are still read.

The server handles ordinary IRC traffic and unlocks the storage vault, so run CryptIRC on a server you trust. Encrypted storage does **not** make ordinary IRC traffic end-to-end encrypted or make the server unable to read unlocked data. AI providers, GIF services, and link previews are optional external integrations.

Auto-encrypt for private messages is off until you turn it on, so private messages go out like normal IRC. To encrypt a chat, run `/encrypt on <nick>` or use the lock in the chat: your CryptIRC asks theirs for its keys over hidden CTCP messages, on any IRC network. Nobody is ever probed by itself, so people without CryptIRC never see anything. If they use CryptIRC with encryption off, they get one **wants to encrypt this chat — Turn on / Not now** prompt; if they don't use CryptIRC, you are told, and nothing is sent unencrypted behind your back. Accounts on the same CryptIRC server, and contacts already known to use CryptIRC, encrypt by themselves when both have auto-encrypt on (with PM protection on, only people you know: anyone else is answered as on IRC, that is not at all). The **Auto-encrypt private messages** switch in the encryption panel (or `/encrypt auto on`) means: accept encryption requests automatically. Turning auto-encrypt off (`/encrypt auto off`) changes only how new chats start: a chat that is encrypted stays encrypted until you run `/encrypt off <nick>` for that person. New contacts are trusted on first use, like Signal: the safety phrase is shown when a chat becomes encrypted, and you are warned if an identity changes (`/encrypt confirm-new on` asks you first on that device). Turning encryption off keeps saved sessions, and turning it on again resumes them.

**Compare the safety phrase.** `/encrypt verify <nick>` shows 26 words: 13 from your keys and 13 from theirs, the same on both sides. Read them to each other by voice or in person, then mark the contact with `/encrypt trust <nick>`. If your contact sees only 12 words, their CryptIRC is 0.5.49 or older; `/encrypt verify` shows that phrase too, marked as the weaker check. A first contact that nobody compares is trusted on first use.

**Post-quantum protection is never dropped silently.** If someone's keys arrive without the post-quantum part although their CryptIRC supports it, nothing is set up and CryptIRC asks you: try again, or set this chat up without it once (`/encrypt classic <nick>`). The same when someone sets up a chat with you without it. Where a contact really has no post-quantum key yet, the chat works, says so on every setup, and its lock shows a `!` until the session is restarted with it.

While a new encrypted chat is being set up, the composer shows **🔐 Setting up encryption… ~N s** with a bar that fills as the keys arrive and the key exchange goes out, then **Encrypted ✓**. Between two CryptIRC 0.5.49 or newer, the key exchange takes 5 IRC lines instead of 7 (the same keys, post-quantum part and signatures, packed tighter).

**No silent downgrade.** Which chats you encrypted, your own on/off choice and contacts confirmed as keeping encryption off are stored sealed with your own keys, so a forged "they keep encryption off" from a server or a nick squatter is ignored. An encrypted message is never sent again without encryption by itself: if the other side seems to have turned encryption off, the message is marked **not sent** with **Restore draft**, and it goes out unencrypted only after your own `/encrypt off <nick>` or `/encrypt peer-off <nick>`. Key exchanges must carry a signed date: one without it, one older than 30 days, or one already used is refused, also under another nick, during a simultaneous start and across reconnects. An encrypted message that is sent or logged a second time shows as "Copy of an encrypted message you already received", never as a new message.

**Nick changes.** When a contact changes nick (bob → bob|away), the chat follows: what you type to the new nick is encrypted with your contact's keys, so only they can read it, and the chat says "seems to be bob under another nick" until they write back encrypted. Only that proves it is them. When the nick quits, changes again, is taken by someone else, or stays silent for a week, it is held: nothing goes to it unencrypted until it proves itself or you decide (`/encrypt on <nick>` or `/encrypt off <nick>`). An encryption request under that nick from a different identity is refused with a warning.

**A new or signed-out browser asks first.** A browser with no saved CryptIRC data (a new browser, a private window, or any browser after you signed out) has only your recovery code, and the code proves only the key. Such a browser no longer takes the server's word for the rest. It loads encryption data in an old storage format only after a warning that you accept, it prints what it loaded and when your settings were last saved, and it asks before it uses settings older than 30 days or starts with none. Signing in as another account on a browser that holds an account's data asks before that data is removed, and an "account deleted" message the page did not ask for signs you out without removing anything. Before its first unlock, such a browser holds the chats your server lists as encrypted and follows the server for the rest; the chat says when a message went out unencrypted that way. What it cannot notice is a real copy of your settings that is up to 30 days old: if a contact, chat or channel you know as encrypted is missing on a new browser, do not write anything private from it and check on a device you already use. After updating to 0.5.50, unlock once on a browser you already use, before you use a new one, and unlock before you write anything private on a new browser.

**PM protection** (`/pmprotection`) keeps your keys from strangers: someone not on your allow list gets no answer to an encryption request (no keys, no "busy", nothing), and it never counts as their one allowed first message. When you start encryption yourself with protection on, that person is added to your allow list (`/pmremove <nick>` undoes it). While your vault is locked and the server has no record of this setting yet, it counts as on: strangers get no answer, people you know are answered as before. PM protection does not hide that you use CryptIRC: CTCP VERSION is answered as on any IRC client, and the automatic reply PM protection sends to a stranger names CryptIRC.

Your encryption identity is one per account, the same on every network. With **Auto-encrypt private messages** on and PM protection off, anyone on IRC can ask for it with one request (CryptIRC tells you in the status window when a stranger did). That lets them tell that your nicks on different networks, or before and after a nick change, belong to one account. To answer only people you know, turn on PM protection, or keep the account setting off and encrypt chats on purpose.

**Nothing leaks from encrypted chats by the side door.** Lookups (`/gif`, `/w`, `/wiki` and similar) ask before your search goes to an outside service; in encrypted channels a topic with text and `/setname` ask first, and kick, part and quit reasons are not sent; `/away` with a message asks first when people in your encrypted chats would see it. A command typed in an encrypted chat whose text would leave unencrypted asks first and keeps your text: a mistyped command such as `/mee …` (IRC would get it as a raw line), `/quote`, `/note`, `/tell`, `/q`, `/seen`, `/8ball`, `/roll`, `/shorten`, `/mode` with words that are not modes, and a line that starts with "/ ". A raw line or a CTCP with text aimed at an encrypted chat is refused in the browser. Commands to services and operator commands (`/ns`, `/cs`, `/identify`, `/oper`, `/kill` and the like) name their own addressee and do not ask; what you type after them is not end-to-end encrypted, as on any IRC client. These questions open with Cancel selected and ignore a quick or held Enter. A line that arrives unencrypted in an encrypted chat is marked **NOT ENCRYPTED**, live and when it is read from history. Typed history and other message text kept in the browser is sealed, the draft of an encrypted chat is kept sealed across a reload (or not at all while encryption is locked), push notifications for encrypted messages carry no ciphertext, and the AI bot never receives encrypted messages.

**Clients that can't encrypt are kept out.** The terminal client, MCP tools, bots and perform commands cannot encrypt. The server refuses their text for every chat and channel that it knows, or that your unlocked browser reports, as encrypted, including a contact who changed nick and a chat you encrypted on purpose that has no session yet. The terminal client says so ("Not sent: bob is end-to-end encrypted in CryptIRC, and this client cannot encrypt"). A network's configured quit message is not shown in an encrypted channel. This guard works from a list kept on the server: it prevents accidents, it is not a protection against the server.

When an encryption problem comes up between you and someone else, CryptIRC shows a pop-up with plain next steps for both of you, with the exact commands (Run and Copy for yours). When the other person has to act, they automatically get a short notice with their command. If they keep encryption off in a chat you encrypt on purpose, their CryptIRC shows them a **Turn on / Not now** prompt instead; no notice is sent for that. The chat keeps a **How to fix** button next to the problem.

Use `/encrypt unlock` or **Unlock encrypted chats** in the encryption panel to set up E2E. Save the generated recovery code. You’ll need it on another device, after clearing browser data, and once to let a browser remember encrypted chats. The client sends only the wrapped E2E keyring to the server. Changing your vault passphrase leaves the recovery code valid. Accounts on an older keyring upgrade with their recovery code at the next unlock and keep their identities and conversation keys; if the upgrade question appears for an account that already has a recovery code, or for a new account, or one that never used encrypted chats before, do not continue (the server is then not telling the truth). `/encrypt devices` lists the browsers that remember encrypted chats and shows which are locked (a locked browser asks for your vault passphrase), and `/encrypt forget-device <id|all>` makes one (or all others) forget the saved key; the server enforces it. Signing out also takes that browser off the list. Unlocking over plain `http://` asks first, once per browser.

**Replace your recovery code.** `/encrypt new-recovery-code` (or **Change recovery code** in the encryption panel) gives the account a new recovery code and locks everything it stores on the server again with a new key. Use it when someone may have seen your code, or when a device that remembered encryption was lost. You need your current code. Once the change has started, keep both codes until the app says Done: from then on it can complete even if the page closes. Afterwards the old code stops working, your other devices ask for the new one (check each of them: your server passes the change on, and `/encrypt fingerprint` shows the same number of code changes on every device that has the new code), and browsers that remembered encryption forget it. Your contacts notice nothing. It cannot take back what is already out: someone who had your old code and a copy of the server's data keeps what was in that copy, so in that case also run `/encrypt reset-identity`, `/encrypt rotate` and compare safety phrases with `/encrypt verify`.

**Keys renew by themselves.** The keys other people use to start a chat with you (the signed prekey and the post-quantum prekey) are replaced every week while a browser has encryption unlocked. A replaced pair is kept for 33 days, so a chat started with it still opens, and is then deleted. A new vault passphrase needs at least 10 characters; an existing vault keeps opening with the passphrase it has.

The web client still trusts the code served by your CryptIRC host: the protections above are against a server that lies in its answers, not against one that changes the app's code. Upgrading from an old storage format replaces the old storage key, and previously exposed identity keys or channel keys require their own rotation (`/encrypt reset-identity`, `/encrypt rotate`). What each protection does not cover is listed under **Known limits** in the [changelog](docs/CHANGES.md).

Encrypted chats send text over IRC. File uploads and server-hosted pastes are unavailable there because those features store the original content on the host.

Shared channel keys are tied to the connection they are created, rotated or added on. To use one key on another connection too, show it with `/encrypt share` and add it there with `/encrypt add`. Keys from earlier versions keep working on all your connections until you tie them with `/encrypt scope`; after that, the channel on your other connections holds your messages (never sends them unencrypted) until you add the key there too. A browser that gets a channel key only from the server (a new or cleared browser, or another of your devices) reads the channel right away but holds your messages. For a key that was made or rotated with CryptIRC 0.5.50 or later, sending starts when another member writes with that key, or when you choose **Send anyway** (`/encrypt send-anyway`). Messages from your own nicks, on any of your connections, never count. A member's message shows that the key is in use, so a server cannot make a new browser send with an old key that nobody writes with any more. It does not show that the key is the newest one: after a key change, a removed member who works together with the server, or a member who has not added the new key yet, can still write with the old one. To rule that out, add the key code you get from a member (`/encrypt add`), or rotate the key (`/encrypt rotate`). For every older key, messages from others do not start it, because a server that could once read your stored keys could write such a message itself: choose **Send anyway**, add the key code, or rotate the key. Rotating gives the channel a key of the new kind; adding an old key's code again does not. A browser that already sends in a channel holds your messages too when the channel's key is changed and nothing shows that one of your own devices changed it; the chat then says "The shared key for #chan was changed (key generation N), but this browser cannot confirm that one of your own devices did it." That is normal after you changed the key on a device or in a tab that still runs CryptIRC 0.5.49 or older: choose **Send anyway** once on each of your other devices. If you did not change the key, do not send: add the key code a member gives you (`/encrypt add`) or rotate the key (`/encrypt rotate`). A channel where others write with a shared key this browser does not have holds your messages too, until you add the key or run `/encrypt off` there to allow plain text. After `/encrypt rotate`, give the new key code to every member: until they add it, their messages still use the old key, and anyone who has the old key can read them.

## Commands and shortcuts

Type `/` in the composer to browse commands, or use `/help` for the in-app reference.

| Start with | Action |
| --- | --- |
| `/join #channel` | Join a channel. |
| `/query nick` | Open a private conversation. |
| `/whois nick` | Look up a user. |
| `/dnd on` | Enable Do Not Disturb. |
| `/split` | Open a second conversation beside the first. |
| `Tab` | Complete a nickname. |
| `@`, `#`, `:` | Find nicknames, channels, or emoji. |

<details>
<summary><strong>Full command and keyboard reference</strong></summary>

All 100+ commands show in the `/` autocomplete dropdown. Type `/` to browse.

**Channel:**

| Command | Description |
|---------|-------------|
| `/join #channel [key]` | Join a channel (auto-adds # if missing) |
| `/part [#channel] [reason]` | Leave a channel |
| `/cycle` | Part and rejoin channel |
| `/topic [text]` | View or set channel topic |
| `/list` | List all channels on the server |
| `/links` | Show server links |
| `/invite nick` | Invite user to channel |
| `/names` | Refresh the nick list |
| `/key #channel [key]` | Save or clear a channel key (+k) |

**Messaging:**

| Command | Description |
|---------|-------------|
| `/msg nick text` | Send a private message |
| `/query nick [text]` | Open a DM window |
| `/me text` | Send an action |
| `/say text` | Send raw text to current target |
| `/notice nick text` | Send a notice |
| `/ctcp nick command` | Send a CTCP command |
| `/slap nick` | Slap someone with a large trout |

**Identity & Info:**

| Command | Description |
|---------|-------------|
| `/nick newnick` | Change your nickname |
| `/away [message]` | Set away status |
| `/back` | Remove away status |
| `/whois nick` | Look up user info |
| `/whowas nick` | Look up offline user |
| `/who #channel` | List users in a channel |

**User Modes:**

| Command | Description |
|---------|-------------|
| `/mode +mode [args]` | Set channel or user mode |
| `/op` `/deop` | Give/remove operator (+o) |
| `/voice` `/devoice` | Give/remove voice (+v) |
| `/halfop` `/dehalfop` | Give/remove half-op (+h) |
| `/admin` `/deadmin` | Give/remove admin (+a) |
| `/owner` `/deowner` | Give/remove owner (+q) |

**Mass Operations:**

| Command | Description |
|---------|-------------|
| `/opall` | Op everyone in the channel |
| `/deopall` | Deop everyone |
| `/mdop` (aliases `/massdeop`, `/drop`) | Strip ALL status (~&@%+) from everyone except you |
| `/voiceall` `/devoiceall` | Voice/devoice everyone |
| `/kickall` | Kick everyone except yourself |

**Moderation:**

| Command | Description |
|---------|-------------|
| `/kick nick [reason]` | Kick a user |
| `/ban nick` | Ban a user (nick!*@*) |
| `/unban mask` | Remove a ban |
| `/kickban nick [reason]` | Kick and ban |
| `/tban nick seconds` | Temporary ban with auto-unban |
| `/banlist` | View the ban list |
| `/unbanall` | Remove ALL bans from channel |
| `/unexemptall` | Remove all ban exempts (+e) |
| `/ignore nick\|mask` | Ignore a user (supports wildcards) |
| `/unignore nick\|mask` | Stop ignoring a user |
| `/ignorelist` | Show your ignore list |

**Services:**

| Command | Description |
|---------|-------------|
| `/ns command` | Send to NickServ |
| `/cs command` | Send to ChanServ |
| `/identify password` | Identify with NickServ |
| `/register password email` | Register with NickServ |
| `/ghost nick` | Ghost a nick |
| `/regain nick` | Recover/regain a nick |

**IRCOp:**

| Command | Description |
|---------|-------------|
| `/oper login password` | Authenticate as IRCOp |
| `/kill nick reason` | Kill a user from the network |
| `/shun` `/gline` `/zline` `/kline` | Server bans with duration/reason |
| `/rehash` | Reload server configuration |
| `/squit server reason` | Disconnect a linked server |

**Encryption:**

| Command | Description |
|---------|-------------|
| `/encrypt unlock` | Set up or unlock encrypted chats on this device (a locked browser that remembers encryption asks for your vault passphrase first) |
| `/encrypt on <nick>` | Encrypt this private chat (asks their CryptIRC for keys, on any IRC network) |
| `/encrypt off [nick]` | End the encrypted session (in a channel: remove the channel key, or allow plain text where you don't have the key) |
| `/encrypt restart [nick]` | Set up a fresh session while keeping encryption on |
| `/encrypt classic <nick>` | When asked: set this chat up without post-quantum protection (counts for that one setup only) |
| `/encrypt peer-off <nick>` | Confirm that a contact really turned encryption off (not for a nick that only seems to be them) |
| `/encrypt auto on` / `/encrypt auto off` | Auto-encrypt private chats with other CryptIRC users (or not); off keeps chats that are encrypted now. `/encrypt enable` / `/encrypt disable` do the same |
| `/encrypt confirm-new on\|off` | Confirm each new encrypted contact yourself on this device |
| `/encrypt status [target]` | Show the encryption status |
| `/encrypt verify <nick>` / `/encrypt trust <nick>` | Show the 26-word safety phrase / mark the contact as verified |
| `/encrypt accept <nick>` / `/encrypt reject <nick>` | Accept a changed identity key (run it again if it says your keys did not load in time) / keep the pinned one |
| `/encrypt fingerprint` | Show your key fingerprint and how many times the recovery code was changed |
| `/encrypt reset-identity` | Create a new identity (contacts see a key change) |
| `/encrypt new-recovery-code` | Replace your recovery code and encryption key |
| `/encrypt devices` | List browsers that remember encrypted chats, and which of them are locked |
| `/encrypt forget-device <id\|all>` | Make a browser (or all others) forget the saved key |
| `/encrypt keygen` | Generate a shared channel key (in a channel) |
| `/encrypt add <32 words>` | Add a shared channel key from its code |
| `/encrypt share` | Show the channel key as words |
| `/encrypt rotate` | Rotate the channel key (every member must add the new key code) |
| `/encrypt scope` | Tie an older channel key to this connection only |
| `/encrypt send-anyway` | Send with a channel key this browser could not check: one that came only from the server, or a changed key it cannot confirm one of your devices made |
| `/encrypt clock-reset` | After this browser's clock was set ahead and is right again: check shared-key messages by the current clock again (asked first) |

**PM protection:**

| Command | Description |
|---------|-------------|
| `/pmprotection` | Open PM protection settings (with it on, strangers' encryption requests get no answer) |
| `/pmallow <nick>` | Allow private messages (and encryption requests) from a user |
| `/pmremove <nick>` | Remove a user from the allow list |
| `/pmallowlist` | Show the allow list |

**Tools:**

| Command | Description |
|---------|-------------|
| `/ascii text` | Generate ASCII block-letter art |
| `/ud word` | Urban Dictionary lookup (sends to channel) |
| `/gif query` (alias `/giphy`) | Search a GIF and send the top match; add a trailing space to open the live picker; `/gif key <k>`, `/gif rating <g\|pg\|pg-13\|r>` — Giphy or Tenor (admin-selectable) |
| `/shorten url` | Shorten a URL with built-in shortener |
| `/stats` | Channel statistics dashboard (top talkers) |
| `/note nick [text]` | Set or view private notes on a nick |
| `/seen nick` | When a nick was last seen and where |
| `/dnd on\|off` | Toggle Do Not Disturb mode |
| `/dnd schedule HH:MM HH:MM` | Schedule quiet hours |
| `/split` | Toggle split view (two channels side by side) |
| `/keepnick [nick]` | Keep a nick (auto-reclaim via ISON + events) |
| `/unkeepnick` | Stop keeping a nick |
| `/listnick` | List all kept nicks with status |
| `/ratelimit ms` | Set message rate limit (default 500ms) |
| `/expire hours` | Auto-delete old messages (0 = off) |
| `/autolock minutes` | Vault auto-lock after inactivity (0 = off) |

**Connection:**

| Command | Description |
|---------|-------------|
| `/connect` | Connect to the current server |
| `/disconnect` | Disconnect from the current server |
| `/quote text` | Send a raw IRC command |

**Client:**

| Command | Description |
|---------|-------------|
| `/close` | Close the current DM or channel tab |
| `/clear` | Clear current chat history |
| `/clearall` | Clear ALL chat buffers |
| `/help` | Show help panel with all commands |
| `/ping nick` | CTCP ping a user |
| `/version nick` | CTCP version a user |
| `/time nick` | CTCP time a user |
| `/monitor nick` | Monitor nick online/offline |
| `/unmonitor nick` | Stop monitoring |
| `/advertise` (alias `/ad`) | Post the CryptIRC promo banner to the current channel |

**Fun & Emotes:**

| Command | Output |
|---------|--------|
| `/prism text` · `/prism on\|off` | Rainbow mIRC colored text, or toggle rainbow for all your outgoing messages |
| `/color <fg>[,<bg>]` · `/color off` | Set a persistent mIRC colour for your messages (codes 0–15 or names like red, blue) |
| `/shrug` | ¯\\\_(ツ)\_/¯ |
| `/tableflip` | (╯°□°)╯︵ ┻━┻ |
| `/unflip` | ┬─┬ノ( º \_ ºノ) |
| `/lenny` | ( ͡° ͜ʖ ͡°) |
| `/disapprove` | ಠ\_ಠ |
| `/rage` | (ノಠ益ಠ)ノ彡┻━┻ |
| `/bear` | ʕ•ᴥ•ʔ |
| `/sparkle text` | ✧･ﾟ: \*✧ text ✧\*:･ﾟ✧ |
| `/finger` | ╭∩╮(︶︿︶)╭∩╮ |
| `/dance` | ♪┏(・o・)┛♪┗(・o・)┓♪ |
| `/rip name` | ⚰️ R.I.P. name ⚰️ |
| `/hug nick` | (づ｡◕‿‿◕｡)づ nick |

**Keyboard Shortcuts:**

| Shortcut | Action |
|----------|--------|
| `Ctrl+K` | mIRC color picker (16 colors, fg+bg) |
| `Ctrl+B` | Bold text |
| `Ctrl+U` | Underline text |
| `Ctrl+I` | Italic text |
| `Ctrl+O` | Reset formatting |
| `Tab` | Smart nick completion (most recent speaker first, cycles) |
| `@` | Nick autocomplete dropdown |
| `#` | Channel autocomplete dropdown |
| `:` | Emoji autocomplete |
| `/` | Slash command autocomplete (100+ commands) |
| `Escape` | Close autocomplete / overlays |
| `↑` / `↓` | Input history navigation |
| `Alt+↑` / `Alt+↓` | Previous / next chat in the chat list (also while typing) |
| `Alt+Shift+↑` / `Alt+Shift+↓` | Previous / next chat with unread messages |
| `↑` / `↓` in the chat list | Move between chats (`Enter` opens, `Shift+F10` shows its options) |
| `Tab` / `Shift+Tab` | Move between controls; inside a window, focus stays in the window |
| `Enter` | Send message |

Screen readers: every control has a spoken name, windows are announced as dialogs, and new
messages in the open chat are read out (Notifications ▸ Screen Reader turns this off).

</details>

<details>
<summary><strong>Settings panels</strong></summary>

Accessible from the sidebar gear menu:

| Panel | Contents |
|-------|----------|
| Notifications | Push alerts, desktop popups, sounds, trigger rules, custom highlight words (tag UI), per-network mute |
| Theme | 257 themes (64 animated), 140 fonts, customize any theme, font sizes, layout, display options, compact mode, colors, brightness, mobile overrides |
| Security | Vault auto-lock timer, message expiry, rate limit, block PMs (+g), auto-rejoin, link previews, spellcheck |
| Monitor | Nick online/offline tracking with push notifications |
| Notepad | Private encrypted auto-saving notes |
| Certs | Client TLS certificate management for SASL EXTERNAL |
| IRCv3 Caps | Toggle individual IRCv3 capabilities per network |
| Ignored Users | Manage ignore list (nick and wildcard mask support) |
| My Uploads | View, manage, and delete uploaded files with thumbnails |
| Sessions | View and revoke active sessions across devices |
| Vault Password | Change vault passphrase (at least 10 characters; re-wraps the vault key; the data keeps its key, so a backup made before the change still opens with the old passphrase) |
| Help | Complete command reference, features list, keyboard shortcuts |
| Admin | User management, registration settings, link-preview mode (off/whitelist/all), GIF picker (provider/mode/keys), max upload size |

</details>

## Architecture

The `cryptirc` web server handles the API, sessions, encrypted storage, uploads, and notifications. The `irc-core` daemon owns the IRC connections. A local Unix socket connects the two services.

```text
Browser / PWA / desktop app / terminal
                  │
          HTTPS + WebSocket
                  │
         cryptirc (Rust / Axum)
                  │
             Unix socket
                  │
       irc-core (persistent IRC)
                  │
           TLS / IRC networks
```

Routine web-server updates restart `cryptirc` while `irc-core` keeps running. Updating or stopping the IRC daemon itself can reconnect those IRC sessions.

| Layer | Technology |
| --- | --- |
| Server | Rust, Tokio, Axum |
| Web client | JavaScript, Web Crypto API, CSS custom properties |
| Desktop | Electron |
| Encryption | AES-256-GCM, Argon2id, HKDF-SHA256, Signal Protocol with PQXDH (ML-KEM-768) |
| Notifications | Web Push / VAPID and desktop notifications |
| Deployment | Caddy, systemd, optional Postfix integration |

## Configuration

### Guest Chat

Guest Chat is off by default. In **Admin → Guest Chat**, tap **Add network**, then turn on **Allow accountless IRC**. A network is either the **TwistedNET preset** (`irc.twistednet.org:6697`) or a **custom IRC server**: a hostname or IP address (private, LAN and tailnet addresses are allowed) and its TLS port. Guests always connect with verified TLS 1.2 or later; for an IP address, also enter the hostname its certificate is issued for (or the IP itself, if the certificate is issued for that IP). A hostname ending in a dot is resolved as an absolute name. Up to 10 networks can be listed. Guests pick one by name on the guest page (the first is the default, and the picker is hidden when there is only one). Changes apply immediately without a restart: guests on a network that is removed, or whose server or WEBIRC setting changes, are disconnected with a message; renaming a network keeps them connected. The last network cannot be removed while Guest Chat is on. If Guest Chat is switched on but no network can be offered (for example, every network uses WEBIRC and the header setting below was removed), the panel says so and guests cannot join until one can. A join uses exactly the settings the guest page showed: if a network's server or WEBIRC setting changed in between, the page refreshes and asks the visitor to join again. Likewise, an edit made in a form opened before another admin changed that network's server or WEBIRC setting is refused, and the form asks to be reopened. A typed WEBIRC password is cleared when the form switches between a custom server and the preset. Switching Guest Chat on while host settings manage it applies to the host's server only; when those settings are removed, the panel's list comes back switched off. The host operator can instead set `CRYPTIRC_GUEST_IRC_ADDR` to a fixed numeric `IP:port` (for the Arch lab: `127.0.0.1:17001`), with `CRYPTIRC_GUEST_IRC_TLS_NAME` for non-loopback destinations; operator settings override and lock the panel's list. Set `CRYPTIRC_BASE_URL` to the origin visitors actually use so their WebSockets pass the origin check.

The **Allow accountless IRC** switch is independent of account registration. Turning it off disconnects existing guests. Guests select an IRC nickname and one `#channel` on the configured network. Closing the tab or app ends the IRC session; if the link goes silent without closing, a heartbeat timeout ends it. There is no automatic reconnect, CryptIRC guest account, saved guest transcript, E2E encryption, or account feature access. The IRC server and other participants can still see or log messages.

Guest IRC traffic originates at the web host. Before enabling on a public instance, coordinate connection limits and channel access with the IRC operator. The guest endpoint limits connections and messages independently of registered IRC sessions, terminates guests after 30 minutes without sending a message (`CRYPTIRC_GUEST_IDLE_MINUTES`), and disconnects unresponsive upstream IRC connections. All guests share one aggregate pace for channel lines (`CRYPTIRC_GUEST_LINES_PER_MINUTE`) and new upstream connections (`CRYPTIRC_GUEST_CONNECTS_PER_MINUTE`). Lines are not queued: when the shared pace is spent, or a guest who just sent exceeds its fair share while the pace is contended, the line or attachment is dropped and the guest sees a "busy" notice and can resend it a few seconds later. Every frame, including a resend, counts toward the per-guest flood limit (8 frames in 5 seconds), and exceeding it ends the session, so retry slowly. The connection allowance is spent only when a guest submits a valid nickname and channel, right before the IRC connection is opened, and one address may use a sixth of it per minute (at least 1) and one IPv4 /24 or IPv6 /48 a quarter (at least 2), rounded down; a guest refused there is asked to wait a minute and connect again. Admission is layered: a global cap (`CRYPTIRC_GUEST_MAX_SESSIONS`), three sessions per address (IPv6 /64), and `CRYPTIRC_GUEST_MAX_PER_PREFIX` per IPv4 /24 or IPv6 /48. Guest connect attempts use their own bounded store, separate from login rate limits: each /24 or /48 has its own quota and its own address table, so attempts refused for one network store nothing and cannot lock out other networks. Admin settings report slot use and refusal counts (no addresses or nicknames). Visitors with no resolved address share a restrictive connection bucket. A trusted proxy that passes conflicting or unparseable client-address headers gets no guest admission: custom proxies must overwrite `X-Real-IP` / `X-Forwarded-For`. The installers' Caddy site keeps `/guest/*` requests out of its access log on Caddy 2.7+ (`skip_log`) and 2.8+ (`log_skip`), and keeps no access log on older Caddy. The sample `deploy/Caddyfile` ships with its access log off; enable it only together with the guest exclusion it describes. Behind nginx, turn `access_log off` for `/guest/` yourself. If a server-assigned nickname cannot be tracked as one IRC token, the guest session ends cleanly. Guest uploads stay off unless needed; when enabled, set `CRYPTIRC_GUEST_FILES_BASE_URL` to a separate https origin (proxying only `/guest/files/` to CryptIRC with the original Host) so attachments are never served from the application origin. If that value is set but unusable, attachments are unavailable rather than served from the app origin. Disabling chat or uploads takes effect immediately and writes a separate deny marker in the data directory (`guest-chat.disabled` or `guest-uploads.disabled`) before updating the admin settings. Startup honors that marker even if the settings write failed or stale settings were restored. Re-enable through the admin panel, not by editing the marker. If storage rejects both writes, repair it or unset `CRYPTIRC_GUEST_IRC_ADDR` before restarting.

**Forward guest IPs via WEBIRC.** Each network in **Admin → Guest Chat** can have its own WEBIRC password (1 to 128 visible characters, no spaces, not starting with `:`). The panel never shows a saved password again; it is stored in the private `admin_settings.json` (mode `0600`) and sent only to that network after its TLS certificate is verified. Changing a network's server removes its saved password unless a new one is entered. The guest page tells visitors when the chosen network receives their IP. With operator settings, set `CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE` to a private regular file (e.g. mode `0600`) with the shared password (one nonempty token, up to 128 bytes); this requires `CRYPTIRC_GUEST_IRC_TLS_NAME` and verified TLS 1.2 or later, even on loopback. Configure the destination to accept WEBIRC only from the web host's exact IRC-facing source IP with that password. Keep CryptIRC's loopback HTTP listener private to its reverse proxy and trusted local processes. Set `CRYPTIRC_REAL_IP_HEADER=x-real-ip` (the proxy must overwrite it with the verified client address) or `x-forwarded-for` (each trusted hop must append its verified peer). List extra trusted proxy addresses in `CRYPTIRC_TRUSTED_PROXIES`; never trust a subnet that contains clients. `off` and `auto` are incompatible with WEBIRC: the panel then refuses WEBIRC passwords and says what to set, and saved WEBIRC networks are not offered to guests until the header is set. Missing, invalid, loopback, or proxy addresses cannot be forwarded as the visitor's identity. This affects Guest Chat only; cloaking follows the IRC network's rules.

**Allow guest uploads** is a separate switch under **Admin → Guest Chat**, off by default. It requires IRCv3 `echo-message`; a file becomes downloadable only after the IRC server echoes the channel send. The limit is one upload up to 1 MiB per 30 seconds and two live files per IP bucket. Links are usable by anyone until the uploader disconnects, or until the file reaches 15 minutes or 24 downloads, whichever comes first. Downloads are also rate-limited by IP. Keep guest URLs out of proxy logs. On disconnect, CryptIRC clears the browser's guest transcript, draft, nickname, channel and file picker, and removes the session's attachments from the server. Short-lived abuse counters remain so reconnects cannot reset rate limits. CryptIRC cannot clear IRC logs, messages shown in other clients, or downloads that already started. This does not change account uploads.

On the linked Arch lab, build with `cargo build --locked --bins`, set `CRYPTIRC_BIN` and `CRYPTIRC_CORE_BIN` to the resulting binaries, and set `IRC_PORT=17001` and `IRC_LEAF_PORT=17003`. Run `node scripts/test-guest-browser.mjs` with uploads off, run it again with `GUEST_TEST_UPLOADS=1`, and run `node scripts/test-guest-policy.mjs`. Use Node's built-in WebSocket support and Chromium. The tests start disposable web/core processes and use throwaway IRC identities.

Run `python scripts/test-guest-webirc.py` with Python `websockets` and OpenSSL for the TLS and proxy-trust checks. Setting `GUEST_WEBIRC_TEST_UNREAL_ROOT` also starts a disposable UnrealIRCd instance under `bwrap` and checks the received addresses via operator WHOIS. The test generates a temporary certificate and private key and trusts that certificate only in its fixture processes.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CRYPTIRC_DATA` | `./data` | Path to the data directory |
| `CRYPTIRC_BASE_URL` | `http://localhost:9000` | Public URL of your instance |
| `CRYPTIRC_BASE_PATH` | `/cryptirc` | URL path prefix |
| `CRYPTIRC_GUEST_IRC_ADDR` | (none) | Fixed numeric IRC destination for Guest Chat |
| `CRYPTIRC_GUEST_IRC_TLS_NAME` | (none) | Verified IRC TLS certificate name; required for non-loopback destinations |
| `CRYPTIRC_GUEST_WEBIRC_PASSWORD_FILE` | (none) | Private password file enabling WEBIRC for Guest Chat only |
| `CRYPTIRC_GUEST_MAX_SESSIONS` | `64` | Concurrent guest sessions (1–256) |
| `CRYPTIRC_GUEST_MAX_PER_PREFIX` | `8` | Concurrent guests per IPv4 /24 or IPv6 /48 (1–64, never above the global cap) |
| `CRYPTIRC_GUEST_IDLE_MINUTES` | `30` | Disconnect a joined guest after this long without sending (5–120) |
| `CRYPTIRC_GUEST_LINES_PER_MINUTE` | `60` | Aggregate guest channel lines per minute from the web host (1–600) |
| `CRYPTIRC_GUEST_CONNECTS_PER_MINUTE` | `12` | Aggregate new guest IRC connections per minute (1–120) |
| `CRYPTIRC_GUEST_FILES_BASE_URL` | (none) | Separate https origin for guest attachment downloads |
| `CRYPTIRC_PORT` | `9001` | Port the server listens on |
| `CRYPTIRC_HSTS` | `on` | Set to `off` to disable the HSTS header (for self-signed / bare-IP deployments) |
| `CRYPTIRC_FROM_EMAIL` | `noreply@cryptirc.local` | Sender address for emails |
| `CRYPTIRC_REGISTRATION` | `open` | Registration mode: `open`, `closed` |
| `CRYPTIRC_REG_CODE` | (none) | Invite code required for registration |
| `CRYPTIRC_IPC_SOCK` | `$CRYPTIRC_DATA/irc-core.sock` | Unix socket path between the web server and the `irc-core` daemon |
| `CRYPTIRC_TRUSTED_PROXIES` | (none) | Extra reverse proxies / CDN ranges (IPs or CIDRs) whose forwarding headers are believed; loopback is always trusted |
| `CRYPTIRC_REAL_IP_HEADER` | `auto` | Header a trusted proxy's client address comes from: `auto`, `x-forwarded-for`, `x-real-ip` or `off` |
| `CRYPTIRC_AI_ALLOW_PRIVATE` | (off) | Allow the AI bot's custom endpoint to reach private/loopback addresses (e.g. a local Ollama). Off by default; enable only when every account is trusted |
| `RUST_LOG` | `info` | Log level |

`CRYPTIRC_REGISTRATION` and `CRYPTIRC_REG_CODE` are fallbacks for while `admin_settings.json` doesn't hold that setting (it does once it is saved in Settings → Admin). How the client address is chosen for rate limits behind a proxy or CDN is explained in [INSTALL.md](INSTALL.md#client-ip-addresses-behind-a-proxy).

For registration, HTTPS, service configuration, and backups, see [INSTALL.md](INSTALL.md) and the [deployment guide](deploy/README.md).

## Community

Questions, bugs, or ideas? Join **#dev** or **#twisted** on `irc.twistednet.org` (TLS port **6697**), or [open a GitHub issue](https://github.com/gh0st68/CryptIRC/issues).

Built by **gh0st** at [TwistedNET](https://twistednet.org/).

## License

Proprietary. All rights reserved.
