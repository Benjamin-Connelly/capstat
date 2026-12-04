# Security

## Captures are untrusted input

capstat hands every capture file to `tshark`, and tshark's protocol dissectors
parse whatever bytes the capture holds. A crafted pcap can exploit a dissector
bug, so treat a capture from someone else like any other untrusted file:

- Run a current, patched Wireshark/tshark. Distribution packages can lag behind
  upstream security fixes; compare your version with the advisories at
  https://www.wireshark.org/security/.
- Analyse captures as an ordinary user, never as root. capstat reads capture
  files; it never captures traffic and never needs elevated privileges.
- For captures from sources you don't trust, use a disposable VM or container.

## Call audio and capture contents

`voip-triage.py` decodes call audio to WAV files in a fresh private temporary
directory (mode 0700) unless you pass `--outdir`. `--no-audio` writes no audio
at all. Captures and WAVs can contain personal data and conversations: don't
attach them to public issues.

## Reporting a vulnerability

Report security bugs privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Please don't open a
public issue for a security bug. Only the latest release is supported.
