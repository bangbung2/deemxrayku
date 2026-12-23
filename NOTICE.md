# Komponen pihak ketiga

Lisensi MIT di repo ini hanya berlaku untuk installer, panel, dan template.

- **Xray-core** (MPL-2.0, https://github.com/XTLS/Xray-core): paket rilis memuat build
  custom 26.11.9 (`go1.27.5 linux/amd64`) yang mendukung transport `dnstt`. Build ini
  bukan rilis resmi XTLS dan kode sumber modifikasinya belum tersedia di repo ini.
  SHA-256 ada di `xray.sha256`. Rilis lama `v1.0.1` (build custom 25.10.15) tetap
  tersedia di halaman Releases.
- **NoobzVPN Server** (proprietary, https://github.com/noobz-id/noobzvpns): tidak
  dibagikan ulang. Installer mengunduhnya dari repo resmi pada commit yang dikunci
  dan memeriksa SHA-256-nya.
