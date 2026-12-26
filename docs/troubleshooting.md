# Troubleshooting

**English** · [Tiếng Việt](troubleshooting.vi.md)

## Undo everything

Quit Yeager from its menu in the notification area. DNS and TCP go back to how they were before Yeager. **TCP › Restore Windows defaults** resets TCP on its own.

If Yeager was closed by a crash or from Task Manager, DNS recovers within seconds and the rest is put back the next time Yeager starts.

## A site won't open

Start with **Home › Site won't open?**. It finds where the site stops and offers the fix. By hand:

1. Pause Yeager for 5 minutes from its menu in the notification area. If the site still doesn't open, the cause is elsewhere.
2. If it opens, look for the site under **Ad blocking › Recently blocked** and unblock it.
3. On **Engine**, try the *Hardened* mode, or add the site to **Skipped domains**.
4. If **Apply to** is *Picked*, add the site. Sites often load parts from other domains; switching to *All* covers those too.

## Ads still show

- Look at the top of the **Ad blocking** page. It says when blocking can't work, and why.
- Turn off "secure DNS" in your browser. With it on, the browser goes around Yeager.
- Ads that come from the site's own domain, as on YouTube, can't be blocked by DNS.
- "May not block everything" means another VPN or a company policy handles DNS on this PC. Yeager steps aside so that names inside that network keep working.

## Tailscale, NetBird and other VPNs

- **Tailscale and NetBird** work alongside Yeager. Names inside those networks go to them, websites go to Yeager. A DNS server they set for everything is not used for websites while Yeager's DNS is on; turn off encrypted DNS in Yeager if you want to use theirs.
- **Another VPN with its own DNS** goes first, so that its internal names keep opening. Ad blocking may miss some ads while it is connected.

## Wi-Fi with a sign-in page

Hotels, cafes and airports block encrypted DNS until you sign in. Yeager notices and offers *Open sign-in page*: it uses the Wi-Fi's own DNS until you are online, 10 minutes at most, then turns encrypted DNS back on. If nothing appears, turn off encrypted DNS on the DNS page, sign in, and turn it on again.

## The Internet feels slower

Run **TCP › Diagnose** and apply the suggestion, or press **Restore Windows defaults**. Inside a VPN, use the *Auto* or *Fast* engine mode.

## Port 53 is busy

Another DNS program is running on this PC, so Yeager's local DNS can't start. DNS stays encrypted through Windows, but the DNS cache, ad blocking and Split DNS don't work until you close that program.

## Windows or antivirus warnings

Yeager is signed with the project's own certificate, not a commercial one, so Windows may say "Windows protected your PC" or "Unknown publisher". Click **More info › Run anyway**.

Some antivirus programs watch Yeager closely because it runs as administrator, loads the WinDivert network driver and runs a local DNS. If yours blocks it, check the file first, then allow `yeager.exe`:

- Download only from the release pages on [GitHub](https://github.com/iamcino/Yeager/releases) or [GitLab](https://gitlab.com/cino-group/yeager/-/releases).
- In PowerShell, in the file's folder, run the line below. It must print `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

  ```powershell
  (Get-AuthenticodeSignature .\yeager.exe).SignerCertificate.Thumbprint
  ```

[Security](../SECURITY.md#verifying-a-download) has the other checks and explains why scanners react.

## Updates don't work

Yeager asks both GitHub and GitLab, so one of them is enough. If neither can be reached, download the installer in a browser and run it over your copy; your settings stay. Versions up to 1.1.4 only know GitHub and need this once if GitHub is blocked.

The reason of a failed update is in `%LOCALAPPDATA%\Yeager\update.log`. If it says `gone after writing` or `os error 225`, an antivirus took the new version away; see [Windows or antivirus warnings](#windows-or-antivirus-warnings). If the new version does not start, Yeager goes back to the old one by itself.

## Remove Yeager

Open **Settings › Apps › Installed apps › Yeager › Uninstall**. This also puts Windows' settings back and removes the sign-in task. Your own settings stay unless you tick the box to delete them. For the portable version, quit and delete its folder, `%LOCALAPPDATA%\Yeager` and `%APPDATA%\Yeager`.

## Still stuck?

[Open an issue](https://github.com/iamcino/Yeager/issues) with your Yeager version, your Windows version (`winver`), and what **DNS › Check** and **Site won't open?** say.
