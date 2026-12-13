# Cessilya Tunneling
## Build APK tanpa PC
1. Buat repo GitHub, unggah isi folder ini (termasuk `.github`).
2. Tab Actions > Build APK > Run workflow.
3. Unduh artifact `cessilya-apk`.

## Catatan
- Butuh server SSH milik sendiri / akun yang sah. Mode SSH_WS butuh server SSH-over-WebSocket (stream mentah setelah 101).
- UDP di mode SSH butuh badvpn-udpgw di server (IPv4).
- Share Net tanpa password: nyalakan hanya di hotspot tepercaya, set proxy klien ke IP HP.
- Deteksi root hanya pemeriksaan dasar dan bisa diakali.
- "Kunci config" hanya menyembunyikan isian di aplikasi; siapa pun yang punya kata sandi file dapat mendekripsinya.
