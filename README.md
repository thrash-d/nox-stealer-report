# NOX, a password stealer from fake GitHub download pages

Fake download pages on GitHub tell visitors to paste a command into PowerShell
to install a Windows app. The command installs a bot, a hidden program that
takes orders from the criminals' server. On December 28, 2026, that server sent
us the program it hands out next, a password stealer. We call it NOX because
the report it writes about each PC starts with "NOX NOX NOX".

NOX takes saved passwords, browser cookies, crypto wallets, cloud and SSH keys,
and the logins of AI tools such as Claude and Gemini. The campaign and its
"Nox" panel were reported on December 7, 2026. We found no public analysis of
the stealer as of December 29, 2026. It isn't NOX STEALER, now called BOMBAY.

Read the report: [NOX stealer report](nox-stealer-report.pdf) (PDF, 25 pages).

## Files

| File | Contents |
|---|---|
| [`indicators.csv`](indicators.csv) | File hashes, addresses, paths, and task names. Addresses are written with `[.]` so they can't be clicked |
| [`nox.yar`](nox.yar) | YARA rules for the loader, NOX, and the bot |
| [`sigma`](sigma) | Sigma rules for the bot, NOX, and the install script |
| [`defender`](defender) | Hunting queries for Microsoft Defender XDR |

The repo has no malware and none of the keys we found in it.

## YARA rules

`NOX_Shared_Loader` finds NOX and the bot as they sit on disk. The other two
rules need an unpacked file or a memory scan, because NOX and the bot are
encrypted on disk.

    yara -r nox.yar <folder>

We tested the rules on December 29, 2026. They caught NOX and the bot, both as
delivered and unpacked, and flagged none of 36,690 clean Windows program files
on one PC. We have one build of each, so a later build could get past them.

The rules don't detect the three helper files NOX carries. Search for those by
hash. The rules for unpacked files also match text files that quote the
same strings, such as `nox.yar` itself.

## Sigma rules and Defender queries

The Sigma rules pass a syntax check. We checked the Defender queries against
Microsoft's column names. None of them have run on real NOX activity, because
we never ran the malware, so start them in watch mode.

| Rule | Log needed |
|---|---|
| [`nox_bot_scheduled_task.yml`](sigma/nox_bot_scheduled_task.yml) | Windows Security event 4698 |
| [`nox_bot_files.yml`](sigma/nox_bot_files.yml) | File events, such as Sysmon 11 |
| [`nox_temp_folder.yml`](sigma/nox_temp_folder.yml) | File events |
| [`nox_locked_file_copy.yml`](sigma/nox_locked_file_copy.yml) | File events |
| [`nox_server.yml`](sigma/nox_server.yml) | Web proxy |
| [`nox_install_command.yml`](sigma/nox_install_command.yml) | PowerShell script block logging |
| [`nox_defender_c_drive_exclusion.yml`](sigma/nox_defender_c_drive_exclusion.yml) | Registry events |

If you load only one, use `nox_bot_scheduled_task.yml`. The bot stays on the PC
after NOX has deleted its own files.

## If you pasted a command

Disconnect the PC. From a different device, sign out of every account, then
change your passwords, starting with email. Page 21 of the report has the rest,
including wallets and keys.

## Credit

MAT Armel at Upstar first reported the wave of fake app pages.
[BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-flood-github-with-fake-windows-apps-in-clickfix-attacks/)
examined the install script, and
[AIR Security](https://www.air.security/blog-posts/the-naughty-list) published
the bot and its server.

## License

The rules, queries, and indicator list are under the [MIT license](LICENSE).
You can share the PDF unchanged, with credit to Thrash'd.
