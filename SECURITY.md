# Keamanan

Cek Bocor adalah pemindai yang berjalan sepenuhnya di browser.

- Tidak ada file yang dikirim ke mana pun. Halaman ini tidak memakai cookie, analitik, atau penyimpanan browser, dan tidak menghubungi server lain. Tes otomatisnya memeriksa bahwa tidak ada permintaan jaringan keluar.
- Di mode kunci bocor, kunci yang ditemukan hanya ditampilkan sebagian. Laporan yang disalin juga disamarkan.
- Di mode kuantum, kunci privat dibaca di browser hanya untuk mengetahui algoritma, kurva, dan ukuran kuncinya. Isi kunci tidak pernah ditampilkan, tidak masuk ke CSV, dan tidak masuk ke CBOM. Potongan kode di laporan menyembunyikan isi blok PEM dan teks base64 yang panjang.
- Kunci contoh di proyek contoh dibuat acak saat tombol ditekan, jadi repositori ini tidak menyimpan kunci asli. Dua sertifikat contoh di mode kuantum hanya berisi kunci publik.

Meski begitu, jangan menyimpan kunci privat di repositori. Kalau Cek Bocor menemukannya, anggap kunci itu sudah bocor dan ganti.

## Batas yang perlu diketahui

Cek Bocor mencocokkan pola, jadi hasil "tidak ditemukan" bukan jaminan aman, dan hasil kosong di mode kuantum bukan berarti aman kuantum. Alat ini bukan pengganti audit kriptografi profesional.

## Melaporkan masalah

Kalau kamu menemukan pola yang salah deteksi atau terlewat, buka issue dengan contoh kode yang sudah dibuang bagian rahasianya. Jangan pernah menempelkan kunci asli di issue.

Kalau kamu menemukan celah keamanan pada halaman itu sendiri, misalnya cara menyisipkan skrip lewat nama file atau isi file, laporkan lewat fitur "Report a vulnerability" di tab Security GitHub kalau tersedia, atau buka issue tanpa menuliskan detail teknisnya.

---

**English:** Cek Bocor runs entirely in the browser. It uploads nothing, uses no cookies, analytics or browser storage, and makes no network requests (the test suite checks this). Leak mode masks the keys it finds. Quantum mode decodes private keys locally only to read their algorithm, curve and size, and never shows, exports or copies their contents. It is a pattern matcher, so an empty result is not a guarantee, and it is not a substitute for a cryptography audit. Report detection mistakes as GitHub issues without real secrets, and security problems in the page itself through GitHub's private vulnerability reporting where available.
