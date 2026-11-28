# cekilis-bot

Her sabah 09:00'da (İstanbul) birkaç çekiliş sitesine bakar, yeni çekilişleri ve
son katılımına 7 gün kalanları `rapor.md` ve `rapor.json` dosyalarına yazar.

Kaynaklar: cekilisevi.gov.tr (MPİ), kampanyahavuzu.com, kimkazandi.com, markampanya.com

- Gizlenecekler: `gizle.txt` (her satıra bir kelime)
- Daha önce görülenler: `gorulen.json` (bot yönetir, elle düzenleme gerekmez)
- Elle çalıştırma: Actions → Cekilis botu → Run workflow
- Telefona bildirim (isteğe bağlı): ntfy uygulamasında bir konu oluştur, adını
  Settings → Secrets and variables → Actions → New repository secret ile
  `NTFY_TOPIC` olarak kaydet.
