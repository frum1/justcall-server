EN | [RU](README.ru.md)

## JustCall Server

This is the server side of a private voice and video calling app. You deploy it on your own domain and stay in full control of your communication: nothing handed to third parties, no strangers, no eavesdropping.

### 🚀 Platform features

- **Closed access:** the only way onto the server is a one-shot invite link (the token lives in the link and never reaches the logs).
- **Mutual contacts:** people find each other by phone number (it is just a label). A contact appears only when **both** sides have added each other's number.
- **Direct connection (P2P):** audio and video go straight between the devices over WebRTC. Where a direct path is unavailable, the traffic goes through the bundled TURN relay.
- **Instant control:** the administrator can change a user's password or disable their account, cutting every active session at once.

### 🛠 Quick install and maintenance

You need a Linux server (with access to Docker) and a domain pointing at it. Open the ports: **80**, **443** (TCP/UDP), **3478** (TCP/UDP) and **49160–49200** (UDP).

Run a single command and the script does the rest (asks for the domain, writes `.env`, brings up Caddy, coturn and the server, and creates the first administrator):

```sh
curl -fsSL https://raw.githubusercontent.com/frum1/justcall-server/main/install.sh | sh
```

> **Handy maintenance commands:**
>
> - **Upgrade:** run the install script again. Your data and `.env` stay untouched.
> - **Health check:** `curl https://<domain>/healthz` (expects `{"status":"ok"}`).
> - **Database backup:** `docker compose cp app:/data/users.db ./users.db.bak`

### ⚙️ Administration with justcallctl

Accounts and invites are managed through the built-in admin tool. The commands run from the project directory (`/opt/justcall` by default) and always carry the prefix `docker compose exec app justcallctl`.

| Main command                  | What it does                                       |
| :---------------------------- | :------------------------------------------------- |
| `user add <login> [--admin]`  | Creates a new user                                 |
| `user phone <login> <number>` | Sets the number (the label) contacts are found by  |
| `user disable <login>`        | Blocks sign-in and cuts the current sessions       |
| `invite create --by <admin>`  | Creates an invite link (lives 48 hours by default) |
| `status`                      | Shows the current calls and who is online          |
