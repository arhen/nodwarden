<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
    <img alt="NodWarden" src="assets/logo-light.png" height="96">
  </picture>
</p>

# NodWarden

NodWarden lets AI agents use credentials from your Bitwarden vault without ever getting the vault.
Review vault, SSH and Git signing requests in your MacBook’s notch, or approve them on a paired iPhone or iPad with [NodWarden Mobile](#approve-from-an-iphone-or-ipad). The Mac keeps the vault session and SSH keys; the mobile device signs approval decisions, not Git commits.

NodWarden is a macOS front end for [Bitwarden Agent Access](https://github.com/bitwarden/agent-access).
Agents use the standard `aac` client; NodWarden replaces the listener on your Mac.

> [!WARNING]
> **Alpha (0.0.x).** NodWarden is very early software, and it builds on Bitwarden Agent Access, which is
> itself in early preview. Expect breaking changes. Always use `aac run`, so the secret goes to the
> process, never into the model's context.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/overview-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="assets/overview-light.webp">
    <img alt="Animated: an agent requests github.com, NodWarden opens in the notch, you approve with Touch ID, one credential is released" src="assets/overview-light.webp" width="960">
  </picture>
</p>

## The problem

Coding agents need real credentials: an API token to deploy, a database password to run a
migration, a GitHub login to open a PR. The usual ways to give them one are all bad:

| What people do | What goes wrong |
|---|---|
| Put the secret in `.env` or the shell | Every agent, script and process can read it, all the time. |
| Paste it into the chat | It's now in the model's context, logs and transcripts. |
| Unlock the whole vault (`export BW_SESSION=…`) | The agent can read *everything*: `bw list items`, `bw export`. |
| Approve with a bare Touch ID prompt | You can't see what you're approving. One touch can hand over the whole vault. |

1Password's CLI asks for approval, but the Bitwarden CLI doesn't. Bitwarden's own answer,
[Agent Access](https://github.com/bitwarden/agent-access), releases one item per request, but its
approval screen is a terminal TUI. It's easy to miss, and anything on your machine that can
type into that terminal can approve for you.

## What NodWarden does

**Approve one request at a time, or explicitly allow a limited window.**

- The agent asks for one item (`aac run --domain github.com …`), never the vault.
- The notch grows open and shows the item's own name, the username, whether a current 2FA code comes with it,
  which device is asking, and a countdown.
- Touch ID starts as soon as a request appears on an empty island: touch the sensor to allow. When
  requests queue up, or one follows another within two seconds, the next one waits for a click, so one
  touch can't release two things. The fingerprint fills red
  as it's released. Cancel the prompt and the request stays open; click **Allow** to bring Touch ID
  back. **Allow 10m** auto-approves the same device and item for a window
  you choose (5, 10, 30 or 60 minutes, or 1 day). A day means up to 24 hours, not past a lock, restart or **End all**. **Deny**, or no answer within 110 s, refuses the request.
- The secret goes into the environment of the agent's child process only. It never reaches
  stdout, so it stays out of the model's context.

### SSH and git signing too

NodWarden also runs an SSH agent with the SSH keys from your Bitwarden vault. Every login and every
git commit signature shows in the notch (host, key, purpose, and the app asking) and needs Touch ID,
like 1Password's SSH agent. Bitwarden's own SSH agent only asks for a click.

```
# ~/.ssh/config
Host *
  IdentityAgent "~/.nodwarden/ssh-agent.sock"
```

For signed commits, set `gpg.format = ssh`, configure `user.signingkey` with the SSH **public** key, and export `SSH_AUTH_SOCK="$HOME/.nodwarden/ssh-agent.sock"` in the environment running Git. OpenSSH’s `IdentityAgent` setting alone does not route `ssh-keygen` through NodWarden. Keys load when the vault unlocks and are wiped from memory when it locks.
Turn off Bitwarden Desktop's own SSH agent so only one agent holds your keys.

### Approve from an iPhone or iPad

**NodWarden Mobile** is an optional, foreground-only companion for iOS/iPadOS 17+. [Build the app and set up the private HTTPS relay](mobile/README.md). For a relay on this Mac, install Tailscale and connect both devices to the same tailnet. In **⚙ → Mobile → Set up private relay on this Mac**, confirm with Mac Touch ID. NodWarden registers the bundled relay as a login item, sets up private HTTPS, and checks the connection before offering the pairing QR. Nothing is registered just by opening the tab. You can still use a separately managed HTTPS relay.

With the Mac awake and NodWarden unlocked:

1. **Pair each device separately (up to four per Mac).** In the Mac notch, open **⚙ → Mobile → Add device**. Select the private relay, choose **Show pairing QR**, and confirm with Mac Touch ID. On the iPhone or iPad, scan the QR and confirm the relay address. Type the **five groups shown on the mobile device** into the Mac and confirm there with Touch ID. Repeat **Add device** with a fresh QR for the next iPhone or iPad. Open the device’s **⋯** menu to **Rename** or **Disconnect** it; neither changes the other pairings. The [Keychain-enabled Mac build](mobile/README.md#remember-devices-on-the-mac) remembers devices and labels after relaunch. The ad-hoc build pairs for this session only. An Agent Access token does not pair an approver.
2. **Make a request.** Leave **Requests** open on the mobile device. For example, run `git commit -S` with the NodWarden SSH socket configured. The notch and the paired device show the same pending request. If an existing Git signing window covers it, no new approval is needed.
3. **Approve or deny.** With **Start biometrics automatically** on, an eligible new request can open Touch ID after two seconds on screen. This approves **once only**. If **Hide names in requests** is on, automatic prompting also needs the separate **Start Touch ID with names hidden** opt-in; the biometric sheet then shows scope, not request details. Cancel to review and retry manually. Face ID and timed approvals require a tap. **Deny request** needs no biometric.
4. **If two devices answer, the first valid decision at the Mac wins.** Opening the request or starting Touch ID does not reserve it. An Allow and a Deny cannot both take effect. Other open devices drop the card on their next check and dismiss a pending biometric prompt. A device that was closed does not wake or replay a finished request; it fetches whatever is pending when reopened.
5. **Check the result.** The Mac checks that the request is still waiting, then performs the operation. For Git, `git verify-commit HEAD` checks the signature when Git has a trusted allowed-signers file configured. Mobile **History**, if enabled, shows approvals from this device confirmed by the Mac—not subsequent uses of a window. A verified Git signature alone doesn’t tell you which device approved it.

<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="assets/mobile-overview-dark-still.webp">
    <source media="(prefers-reduced-motion: reduce)" srcset="assets/mobile-overview-light-still.webp">
    <source media="(prefers-color-scheme: dark)" srcset="assets/mobile-overview-dark.webp">
    <img src="assets/mobile-overview-light.webp" width="650" alt="Git asks the Mac to sign. The paired iPad fetches the offer through the private relay. Touch ID approves once. The iPad returns a signed decision, and the Mac signs the commit with its SSH key.">
  </picture>
</p>

**“Mac unreachable”?** Check the network before forgetting the pairing. For Tailscale Serve, connect both devices to the same tailnet and check that the private HTTPS route still forwards to the running relay; the local relay can be healthy while the route is gone. Restore the **same address** and use **Requests → ⋯ → Check now**. USB installation does not provide network access. After a Mac app restart, check **⚙ → Mobile**. A remembered device reconnects with the updated mobile app; vault unlock is still separate. A session-only device needs a fresh QR. There is no background wake or lock-screen approval.

## How it works

### What you see

| State | Notch |
|---|---|
| **Idle, unlocked.** The mark sits beside the notch with a green open lock (red when locked). | <img src="assets/states/1-idle.png" width="420"> |
| **Request.** The island grows down with everything you need to decide. | <img src="assets/states/3-request.png" width="420"> |
| **Released.** A short confirmation, then it folds back. | <img src="assets/states/5-approved.png" width="420"> |
| **Locked.** Click the island to unlock with Touch ID. Locked = every request is denied. | <img src="assets/states/7-locked-pinned.png" width="420"> |

### One request, end to end

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (aac run)
    participant R as Relay (end-to-end encrypted)
    participant C as aac-core
    participant V as Bitwarden vault (bw)
    participant N as NodWarden (notch)
    participant M as NodWarden Mobile (optional)
    actor U as You

    A->>R: request "github.com"
    R->>C: request (Noise-encrypted, PSK-paired device)
    C->>V: bw get item github.com (session via stdin)
    V-->>C: name, username, URL (password discarded)
    C->>N: item name, username, 2FA?, device (no secret)
    alt Approve in the notch
        N->>U: notch opens
        U->>N: Allow once + Touch ID
    else Approve on the paired device
        M->>N: foreground poll via private mobile relay
        N-->>M: encrypted offer with ticket, scope and deadline
        U->>M: Allow once + device biometrics
        M->>N: signed decision via mobile relay
        N->>N: verify signature, scope and live request
    end
    N->>C: approve (private stdin pipe)
    C->>V: now fetch the secret (and a fresh 2FA code)
    C->>R: the one credential
    R->>A: injected into the child's env
    Note over A: gh auth status runs with GH_TOKEN set<br/>the secret never hits stdout
```

### Who can talk to whom

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.webp">
    <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.webp">
    <img alt="Two separate encrypted paths: a paired iPhone or iPad exchanges offers and decisions with NodWarden through the private mobile relay. Agents request one vault item from aac-core through the Agent Access relay. Vault access and SSH signing stay on the Mac." src="assets/architecture-light.webp" width="960">
  </picture>
</p>

<details>
<summary>Same diagram as text</summary>


```mermaid
flowchart LR
    subgraph agent["Agent machine or process"]
        AAC["aac run"]
    end
    subgraph mac["Your Mac"]
        direction TB
        N["NodWarden<br/>notch UI + Touch ID"]
        C["aac-core<br/>listener"]
        BW[("bw + vault")]
        D["Bitwarden Desktop<br/>Touch ID unlock"]
        N -- "stdin: decisions, session" --> C
        C -- "stdout: request metadata only" --> N
        C -- "session through bw's stdin" --> BW
        N -- "Touch ID unlock (bw or bwbio)" --> D
    end
    AAC <--> AR["Agent Access relay"]
    AR <-- "Requests and credentials · Noise tunnel" --> C
    M["NodWarden Mobile · paired iPhone or iPad"] <--> MR["Private mobile relay"]
    MR <-- "Encrypted offers and decisions" --> N
```

</details>

### What it protects against

| Attack | Why it fails |
|---|---|
| Agent types `y` into the approval prompt | There is no prompt to type into. The only approval channel is NodWarden's private stdin pipe to `aac-core`. |
| Script clicks **Allow** or types your password (AppleScript, Accessibility) | Allow needs Touch ID. The login password and Apple Watch are not accepted. |
| Agent reads the vault session from `ps` while `bw` runs | `bw` gets the session through its stdin, set inside the process. It never appears in any process's argv or environment. |
| Agent sends many requests to fish out the session | Nothing secret leaves `aac-core` before approval: the lookup keeps only the item's name, username and URL. At most 3 requests per device are in progress at once. |
| Agent fakes the host or purpose of an SSH signature | The host comes from a verified `session-bind` (the server's host key must sign the session). A login is only labelled a login if the data is exactly a userauth request for that session and that key. Anything else is shown as "unverified data". |
| A host you reached with `ssh -A` uses your agent | The request is shown as forwarded from that host, needs Touch ID every time, and no Allow window applies to it. |
| Agent reuses your "Allow 10m" | A window covers one key, the shell or agent session it was opened from, and one purpose: logins to one verified host, or git commit signing (the `git` namespace only). Another terminal tab, another agent, another host, another purpose or a forwarded request asks again. A program you start from that same shell or agent while the window is open can use it. |
| A fake `bw` or `node` planted on PATH | Tools are resolved to absolute paths at start. A path that another user could change is refused (administrators excepted: they can already use `sudo`). Both binaries run with hardened runtime. |
| A new Agent Access client tries to pair | Only your reusable PSK is accepted. Rendezvous pairing is refused. Mobile approvers use a separate QR, device comparison code and Mac Touch ID. |
| You walk away | Requests time out after 110 s. Sleep, screen lock, switching to another user, or 15 minutes without keyboard or mouse input locks NodWarden: keys and approval windows are cleared and `bw lock` runs. An "Allow 60m" window ends at the idle lock. |

`aac-core` is a headless Agent Access listener built on Bitwarden's `ap-client`, pinned to the
same commit as `aac` 0.11.0. It uses the same `~/.access-protocol` pairing files as
`aac listen`, so existing agents need no changes.

## Requirements

- macOS 14+, Apple silicon. Without a notch, NodWarden hangs from the menu bar as a pill.
- [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`), logged in. It must be the Node build
  (`npm install -g @bitwarden/cli`, or Homebrew), with `node` installed. The standalone binary download is
  refused: NodWarden hands `bw` the session through Node's stdin so that it never shows in a process environment.
- [Bitwarden Desktop](https://bitwarden.com/download/) with Touch ID unlock enabled.
- For Touch ID unlock, **one** of:
  - `bw` **≥ 2026.10.0** with the server flag `biometrics-sdk-ipc` on. On Vaultwarden ≥ 1.37.5, set
    `EXPERIMENTAL_CLIENT_FEATURE_FLAGS=biometrics-sdk-ipc`. On bitwarden.com, it's on once Bitwarden enables it.
  - [`bwbio`](https://github.com/jeanregisser/bitwarden-cli-bio) **≥ 1.4.3**, which works with any server.

  NodWarden tries official `bw` first, then `bwbio`.
- [`aac`](https://github.com/bitwarden/agent-access) 0.11.0 on the agent side, paired with a reusable PSK.
- Rust, Go (for the bundled mobile relay), and Xcode command line tools to build. End users of a built Mac app do not need Go.

For the optional companion, see the [mobile build and relay instructions](mobile/README.md). The [interactive walkthrough](docs/approver-preview.html) uses fictional requests, not a real vault.

## Build

```sh
./build.sh          # builds aac-core + the app, installs ~/Applications/NodWarden.app
open ~/Applications/NodWarden.app
```

To start it at login, turn on **Open at login** in its Settings (click the island, ⚙ → Settings). If
macOS asks, allow it in System Settings → General → Login Items.

If `bw`/`bwbio`/`node` live somewhere unusual, set `NODWARDEN_PATH` to a PATH string.
`~/Applications/NodWarden.app/Contents/MacOS/nodwarden --tools` prints which ones NodWarden will run.

## Agent side

```sh
export AAC_TOKEN=<reusable PSK token>
aac run --domain github.com --env GH_TOKEN=password -- gh auth status
aac run --id <vault-item-uuid> --env DB_PASS=password -- ./deploy.sh
```

When more than one vault item matches a domain, the request is denied. Use `--id`.
Don't use `aac connect --output json` for real secrets: it prints them to stdout.

**Pairing token.** In Agents, choose New token while the relay is reachable. Copy keeps it on this
Mac only; NodWarden clears it after one minute unless the clipboard has changed.

**Agents.** Creating, renaming, removing and unblocking require Touch ID. Removing a device blocks
that identity, not its reusable token. NodWarden cannot prove which device used which token. Delete
the token separately (or revoke everything) to prevent pairing under a new identity.
Agent connections drop for a couple of seconds while the list is applied; the vault and the SSH
agent stay as they are.

**Mobile.** ⚙ → Mobile pairs an iPhone or iPad to approve this Mac’s requests. Agent tokens do not grant approval rights.

**History.** Click the island, then ⚙ → History: what was asked, by which program or device, and
what happened (allowed, auto, denied, timed out). It is kept in memory only and cleared when NodWarden
quits. Hosts, item names and usernames there and in the Allow list are hidden under a spoiler until you
click them, so a screenshot or screen recording of the notch doesn't show them.

**Settings.** ⚙ → Settings: hiding hosts and names (in lists, and optionally in requests), keeping
history, idle lock (Never to 1 hour), locking on sleep, offering timed approvals, starting Touch ID
by itself, the sound, opening the panel on hover, working from the offline copy, and opening at login. No setting can skip Touch
ID: at most it hides more or asks more often.

**Without a relay.** Mac-local SSH signing and vault unlock do not need a relay. Agent credential requests need the Agent Access relay; mobile approval needs its separate private HTTPS relay.

**Without your vault server.** NodWarden unlocks from the copy of the vault on this Mac, so SSH keys
and secrets keep working. The panel marks it as an offline copy, and NodWarden keeps trying the server
by itself (and right away when the network comes back) until a sync goes through.

**Idle lock.** NodWarden locks after 15 minutes without keyboard or mouse input. Change it with
`defaults write io.github.nodwarden idleLockMinutes -int 30`, or `0` to turn it off.

## Security model

### What NodWarden guarantees

- An agent never receives your vault or a vault session, only the one item you approved.
- A new approval requires Mac Touch ID or a biometric signature from the paired mobile device. Only an explicitly approved, eligible Allow window can cover later requests without another prompt.
- You can review the item and requester, or choose to mask names. SSH requests show the purpose and verified host when available; forwarded requests cannot identify the remote program.
- Secrets go into the agent's child process environment, never to NodWarden's stdout or logs.
- Locking (button, sleep, screen lock, user switch, idle, or a locked vault) clears keys and approval
  windows and runs `bw lock`. If the app crashes or is force-quit, the core still runs `bw lock` before
  it exits.

### What's outside any app's control

NodWarden controls what goes through NodWarden. Two things running as **your own macOS user** don't:

- **Bitwarden Desktop's own Touch ID unlock.** Any program running as you can ask Desktop to unlock the
  vault (that's how the browser extension, `bwbio` and `bw unlock` work), and the prompt reads the same
  *"unlock your vault"* no matter who asked. This is true on any Mac with Bitwarden Desktop and Touch ID,
  with or without NodWarden.
- **Your own files.** A program running as you can replace files you own, including the `bw` CLI in your
  home folder.

So NodWarden protects you from agents on **other machines** completely, and from local agents as long as
they don't attack your user account itself. Two ways to close the rest:

- **Best:** run agents as a separate macOS user, or in a VM or container. They can't reach your Desktop app
  or your files, and they still get secrets through NodWarden.
- **Simple:** only touch Touch ID prompts that NodWarden started. NodWarden always shows its request in
  the notch first.

### Compatibility notes

- Vaultwarden older than 1.37.4 can't log in with `bw` 2026.9.0+ (`KeyIdBackfillError`).
  Upgrade the server, or pin `bw` 2026.8.0.
- Agent Access is an early preview. Its protocol may change.

## FAQ

**Do I need `bwbio`?**
Only if official `bw` Touch ID isn't available to you. It needs `bw` 2026.10.0+ and the server flag
`biometrics-sdk-ipc`. NodWarden tries official `bw` first and uses `bwbio` only as a fallback.
With neither, NodWarden cannot unlock the vault.

**Why not just use `aac listen` and put a GUI on top?**
`aac listen` is a terminal program: you approve by pressing `y`. Any process running as you, including the agent,
can send that key. NodWarden runs its own listener on Bitwarden's `ap-client`, so only NodWarden can answer.
Agents still use the standard `aac run`.

**Why not let Bitwarden Desktop handle requests?**
It doesn't support Agent Access. NodWarden only uses it for Touch ID unlock.

**Why not `bw serve`, or Touch ID before every `bw` command?**
Both hand out the whole vault. `bw serve` has no approval step. A bare Touch ID prompt doesn't show what you're
approving, and one touch gives a full session. NodWarden releases one item, and you see which one.

**Why Touch ID on Allow?**
A script can click a button, or even type your password. It can't touch the sensor. NodWarden accepts only
Touch ID on the Mac (no password or Apple Watch fallback). A paired mobile device can approve while the Mac is awake and NodWarden remains unlocked; it cannot wake the Mac or unlock its vault.

**Why a relay?**
Agent Access uses one, so agents can run on other machines. It's end-to-end encrypted, so it can't read your secrets,
but it does see connection metadata.

**Does it work with Vaultwarden? 1Password?**
It works with both bitwarden.com and Vaultwarden. 1Password isn't supported; its CLI has its own approval prompt.

**Is it secure?**
This is alpha software, not an independent security certification. Agents receive one approved item, not the vault or its session. The mobile companion signs the exact request and scope; the Mac remains responsible for checking both before release. It can't control what any program running as your own user can already do,
like triggering Bitwarden Desktop's Touch ID unlock. Run agents as a separate macOS user to rule that out.
See [Security model](#security-model).

**Does it phone home?**
Mobile approval contacts the HTTPS relay you select. Without mobile enrollment the Mac UI does not poll that relay. `aac-core` talks to the Agent Access relay,
and `bw` talks to your Bitwarden server as it always does.
Item icons are drawn locally from the name's first letter.

**Where are the logs?**
`~/Library/Logs/NodWarden/aac-core.log`, readable only by you. Secrets are never written there.

## License

Apache-2.0. `core/src/storage/*` includes modified code from
[bitwarden/agent-access](https://github.com/bitwarden/agent-access) (Apache-2.0, © Bitwarden Inc.).
NodWarden is not affiliated with or endorsed by Bitwarden.

## Docs artwork

The README images are rendered from code. `swift docs/diagrams.swift` redraws the static images;
`docs/animate.sh` redraws the animated Mac overview. Run `docs/animate.sh mobile` for the mobile animation and reduced-motion stills, or `docs/animate.sh architecture` for the two relay paths (ImageMagick and WebP tools).
