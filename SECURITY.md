# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public issue for them.

Include the `wherein` version or commit, your operating system, and the smallest repository or
input that shows the problem. You can expect a first reply within seven days.

## What counts

`wherein` reads an untrusted repository and writes text that is sent to a language model, so these
are in scope:

- reading a file outside the project root, through a symbolic link, a junction or a race;
- opening a device, pipe or socket, or hanging on one;
- unbounded memory, time or output from a crafted repository, `.git/index`, config file or prompt;
- a file's contents or name forging or closing the `<<<FILE ...>>>` boundaries;
- a credential in a documented shape reaching the output unredacted;
- a credential file that the documentation says is never read being read or listed.

Secrets in shapes the rules do not know are a request for a new rule rather than a vulnerability:
redaction is best-effort pattern matching, as the README explains. On Windows, folders above a
file are checked before it is opened, so a folder swapped for a link at that moment is a known
limit that the README describes.

## Supported versions

Fixes go into the latest release.
