# Komponen pihak ketiga

Lisensi MIT di repo ini hanya berlaku untuk installer, panel, dan template.

- **Xray-core** (MPL-2.0, https://github.com/XTLS/Xray-core): paket rilis memuat build
  custom 25.10.15 yang ditambah transport `dnstt`, berbasis commit
  `b69a376aa1b61ad94c9c05b2c2cd263567b8cc23`. Build ini bukan rilis resmi XTLS dan
  kode sumber modifikasinya belum tersedia di repo ini. SHA-256 ada di `xray.sha256`.
- **NoobzVPN Server** (proprietary, https://github.com/noobz-id/noobzvpns): tidak
  dibagikan ulang. Installer mengunduhnya dari repo resmi pada commit yang dikunci
  dan memeriksa SHA-256-nya.
