"""
Cekilis botu: her sabah birkac cekilis sitesine bakar, YENI cekilisleri ve
son katilimina 7 gun kalanlari rapor.md / rapor.json dosyalarina yazar.

Kaynaklar (her biri icin liste sayfasina gunde 1 istek):
  - cekilisevi.gov.tr   (Milli Piyango Idaresi'nin resmi listesi, JSON)
  - kampanyahavuzu.com  (ana sayfa: tarih, odul, sonuc ilan tarihi tek sayfada)
  - kimkazandi.com      (RSS yok; "En Yeniler" liste sayfasi)
  - markampanya.com     (cekilisler kategorisinin RSS akisi)

Son katilim tarihi yalnizca detay sayfasinda olan kaynaklarda (kimkazandi,
cekilisevi) sadece YENI cekilislerin detayina bakilir: en fazla MAX_DETAY tane,
istekler arasinda bekleyerek. Tamamen tek istekle calissin istersen MAX_DETAY = 0 yap.

Depoya kisisel bilgi yazilmaz.
"""

import json
import os
import re
import sys
import time
import unicodedata
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from xml.etree import ElementTree as ET

import requests
from bs4 import BeautifulSoup

# ----------------------------------------------------------------- ayarlar
MAX_DETAY = 8            # kaynak basina, bir calismada en fazla kac detay sayfasi
BEKLE = 3                # ayni siteye iki istek arasi saniye
ZAMAN_ASIMI = 30
HAFTA_SINIRI = 40        # rapor.json'daki "hafta_yeni" listesinin ust siniri
MD_YENI_SATIR = 15       # rapor.md'deki yeni cekilis satiri ust siniri
MD_SON_GUN_SATIR = 8     # rapor.md'deki "son 7 gun" satiri ust siniri
SAKLAMA_GUN = 240        # cok eski kayitlar gorulen.json'dan silinir

KOK = Path(__file__).resolve().parent
GORULEN = KOK / "gorulen.json"
GIZLE = KOK / "gizle.txt"
RAPOR_MD = KOK / "rapor.md"
RAPOR_JSON = KOK / "rapor.json"
SON_CALISMA = KOK / "son_calisma.txt"

TR = timezone(timedelta(hours=3))
BUGUN = datetime.now(TR).date()

REPO = os.environ.get("GITHUB_REPOSITORY", "")
UA = "cekilis-bot/1.0 (gunde bir kez calisan kisisel bot" + (f"; https://github.com/{REPO}" if REPO else "") + ")"
OTURUM = requests.Session()
OTURUM.headers.update({"User-Agent": UA, "Accept-Language": "tr-TR,tr;q=0.9"})


# ----------------------------------------------------------------- yardimcilar
_EK_SERTIFIKA = {}  # alan adi -> ara sertifikalari eklenmis CA dosyasi


def getir(url, **kw):
    parca = requests.utils.urlparse(url)
    host = parca.hostname
    try:
        r = OTURUM.get(url, timeout=ZAMAN_ASIMI, verify=_EK_SERTIFIKA.get(host, True), **kw)
    except requests.exceptions.SSLError as e:
        if host in _EK_SERTIFIKA or "CERTIFICATE_VERIFY_FAILED" not in str(e):
            raise
        # Bazi siteler ara sertifikayi gondermiyor (tarayicilar bunu kendisi tamamlar).
        # Eksik ara sertifikayi sitenin kendi sertifikasindaki adresten indirip
        # guvenilir kok listesine ekliyoruz. Dogrulama KAPATILMAZ.
        _EK_SERTIFIKA[host] = ara_sertifika_paketi(host, parca.port or 443)
        r = OTURUM.get(url, timeout=ZAMAN_ASIMI, verify=_EK_SERTIFIKA[host], **kw)
    r.raise_for_status()
    return r


def ara_sertifika_paketi(host, port=443):
    import socket
    import ssl
    import tempfile

    import certifi
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
    from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

    # Yalnizca sunucunun kendi sertifikasini okumak icin (veri alisverisi yok)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=ZAMAN_ASIMI) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    sertifika = x509.load_der_x509_certificate(der)

    eklenen = []
    for _ in range(3):
        try:
            aia = sertifika.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        except x509.ExtensionNotFound:
            break
        adresler = [a.access_location.value for a in aia if a.access_method == AuthorityInformationAccessOID.CA_ISSUERS]
        if not adresler:
            break
        veri = OTURUM.get(adresler[0], timeout=ZAMAN_ASIMI).content
        try:
            ust = x509.load_der_x509_certificate(veri)
        except ValueError:
            try:
                ust = x509.load_pem_x509_certificate(veri)
            except ValueError:
                ust = pkcs7.load_der_pkcs7_certificates(veri)[0]
        if ust.issuer == ust.subject:
            break  # kok sertifikaya ulasildi; koke ancak certifi listesindeyse guvenilir
        eklenen.append(ust.public_bytes(Encoding.PEM).decode())
        sertifika = ust
    if not eklenen:
        raise RuntimeError(f"{host}: sertifika dogrulanamadi ve eksik ara sertifika bulunamadi")

    dosya = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    dosya.write(Path(certifi.where()).read_text())
    dosya.write("\n" + "\n".join(eklenen))
    dosya.close()
    print(f"[{host}] eksik ara sertifika tamamlandi ({len(eklenen)} adet)", file=sys.stderr)
    return dosya.name


def sade(metin):
    """Turkce harfleri sadelestirip kucuk harfe cevirir (karsilastirma icin)."""
    metin = (metin or "").replace("İ", "i").replace("I", "ı").lower()
    metin = metin.translate(str.maketrans("çğıöşü", "cgiosu"))
    metin = unicodedata.normalize("NFKD", metin)
    return "".join(c for c in metin if not unicodedata.combining(c))


def bosluk(metin):
    return re.sub(r"\s+", " ", metin or "").strip()


def tarih_coz(metin):
    """'17-01-2027', '17.01.2027', '2027-01-17T..' -> 'YYYY-MM-DD' ya da None."""
    if not metin:
        return None
    metin = str(metin)
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", metin)
    if m:
        y, a, g = m.groups()
    else:
        m = re.search(r"(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})", metin)
        if not m:
            return None
        g, a, y = m.groups()
    try:
        return date(int(y), int(a), int(g)).isoformat()
    except ValueError:
        return None


def harcama_bul(metin):
    """Katilim kosulu metninden kisa bir ozet cikarir."""
    s = metin or ""
    m = re.search(r"[Hh]er\s+([\d.]+)\s*(?:TL|₺)", s) or re.search(r"([\d.]+)\s*(?:TL|₺)\s*ve\s*(?:üzeri|katları)", s)
    if m:
        return f"her {m.group(1)} TL'ye hak"
    ss = sade(s)
    if "sifre" in ss and ("ambalaj" in ss or "urun" in ss):
        return "ürün şifresi"
    if "ucretsiz" in ss or "bedava" in ss:
        return "ücretsiz"
    return None


DURAK = set(
    "cekilisi cekilis cekilisleri kampanyasi kampanya kampanyalari ve ile kazan kazanma sansi firsati "
    "buyuk odul odulu odullu adet yeni mobil ocak subat mart nisan mayis haziran temmuz agustos eylul "
    "ekim kasim aralik a.s as sti ltd tic san".split()
)


def anahtar_kelimeler(baslik):
    kel = re.findall(r"[a-z0-9]+", sade(baslik))
    return {k for k in kel if k not in DURAK and not re.fullmatch(r"20\d\d", k) and len(k) > 1}


def ayni_mi(a, b):
    """Iki kayit ayni cekilisi mi anlatiyor? (farkli sitelerden gelen kopyalar)

    Siteler ayni kampanyaya farkli adlar veriyor ("Komagene 20. Yil" /
    "Komagene Gene Gelsin"). Kural: marka (ilk kelime) ayni olmali, sonra
      - markampanya'nin tarihi olmadigi icin ayni marka yeterli,
      - iki kaydin son katilim tarihi ayniysa ayni,
      - yoksa basliklarin yarisi ortaksa ayni.
    Ayni sitedeki iki kayit hicbir zaman birlestirilmez.
    """
    if a.get("kaynak") == b.get("kaynak"):
        return False
    ilk_a = re.findall(r"[a-z0-9]+", sade(a.get("baslik")))[:1]
    ilk_b = re.findall(r"[a-z0-9]+", sade(b.get("baslik")))[:1]
    if not ilk_a or ilk_a != ilk_b:
        return False
    if "markampanya" in (a.get("kaynak"), b.get("kaynak")):
        return True
    if a.get("son_katilim") and a.get("son_katilim") == b.get("son_katilim"):
        return True
    ka, kb = anahtar_kelimeler(a.get("baslik")), anahtar_kelimeler(b.get("baslik"))
    return bool(ka and kb) and len(ka & kb) / len(ka | kb) >= 0.5


def gizli_mi(oge, gizle_listesi):
    metin = sade(oge.get("baslik", "") + " " + oge.get("link", ""))
    return any(g in metin for g in gizle_listesi)


# ----------------------------------------------------------------- kaynaklar
# Her kaynak bir liste dondurur: {uid, kaynak, baslik, link, son_katilim, cekilis, ilan, odul, katilim, detay}


def kaynak_cekilisevi(durum, gorulen):
    taban = "https://siteapi.cekilisevi.gov.tr/"
    sonuc = []
    sayfa, toplam = 1, None
    while True:
        r = getir(taban + "Cekilis/Active", params={"pageNumber": sayfa, "pageSize": 100})
        j = r.json()
        veri = j.get("data", []) if isinstance(j, dict) else j
        toplam = j.get("totalRecords") if isinstance(j, dict) else len(veri)
        for v in veri:
            sonuc.append({
                "uid": f"cekilisevi:{v.get('id')}",
                "kaynak": "cekilisevi",
                "baslik": bosluk(v.get("baslik")),
                "link": f"https://www.cekilisevi.gov.tr/cekilis-detay/{v.get('id')}",
                "cekilis": tarih_coz(v.get("tarih")),
                "_id": v.get("id"),
            })
        if not veri or toplam is None or len(sonuc) >= toplam or sayfa >= 5:
            break
        sayfa += 1
        time.sleep(BEKLE)

    # Detay: once yeni olanlar, sonra detayi eksik eski kayitlar (cekilis tarihi en yakin olan once)
    ilk = "cekilisevi" not in gorulen.get("ilk_calisma", {})
    adaylar = [o for o in sonuc if not (gorulen["ogeler"].get(o["uid"]) or {}).get("detay")]
    adaylar.sort(key=lambda o: (o["uid"] in gorulen["ogeler"], o.get("cekilis") or "9999"))
    if ilk:
        # ilk calismada ~80 kaydin hepsine bakmamak icin yalnizca en yakinlar
        adaylar.sort(key=lambda o: o.get("cekilis") or "9999")
    anahtarlar = set()
    for o in adaylar[:MAX_DETAY]:
        time.sleep(BEKLE)
        try:
            d = getir(taban + f"Cekilis/Detail/{o['_id']}").json()
        except Exception as e:  # tek detayin hatasi butun isi durdurmasin
            durum.setdefault("uyari", []).append(f"detay {o['_id']}: {e}")
            continue
        if isinstance(d, dict) and isinstance(d.get("data"), dict):
            d = d["data"]
        duz = {}
        _duzle(d, "", duz)
        anahtarlar.update(duz.keys())
        o.update(_cekilisevi_detay(duz))
        o["detay"] = True
    if anahtarlar:
        durum["detay_alanlari"] = sorted(anahtarlar)[:60]
    for o in sonuc:
        o.pop("_id", None)
    return sonuc


def _duzle(d, on, cikti):
    if isinstance(d, dict):
        for k, v in d.items():
            _duzle(v, f"{on}{k}.", cikti)
    elif isinstance(d, list):
        for i, v in enumerate(d[:20]):
            _duzle(v, f"{on}{i}.", cikti)
    else:
        cikti[on.rstrip(".")] = d


def _cekilisevi_detay(duz):
    """Alan adlarini tahminle eslestirir (API belgesi yok)."""
    def bul(*parcalar, haric=()):
        for k, v in duz.items():
            ks = sade(k)
            if all(p in ks for p in parcalar) and not any(h in ks for h in haric) and v not in (None, ""):
                return v
        return None

    out = {}
    bitis = bul("bitis") or bul("son", "katilim")
    out["son_katilim"] = tarih_coz(bitis)
    ilan = bul("sonuc", "tarih", haric=("gazete",)) or bul("ilan", "tarih") or bul("yayin", "tarih")
    out["ilan"] = tarih_coz(ilan)
    ck = bul("cekilis", "tarih", haric=("sonuc", "izin"))
    if tarih_coz(ck):
        out["cekilis"] = tarih_coz(ck)
    kosul = bul("katil") or bul("sart") or ""
    kosul = BeautifulSoup(str(kosul), "html.parser").get_text(" ") if "<" in str(kosul) else str(kosul)
    out["katilim"] = harcama_bul(kosul)
    odul = bul("ikramiye", haric=("tarih", "teslim")) or bul("odul", haric=("tarih",)) or bul("hediye", haric=("tarih",))
    if odul:
        odul = BeautifulSoup(str(odul), "html.parser").get_text(" ") if "<" in str(odul) else str(odul)
        out["odul"] = bosluk(odul)[:120]
    return out


def kaynak_kampanyahavuzu(durum, gorulen):
    r = getir("https://www.kampanyahavuzu.com/")
    soup = BeautifulSoup(r.text, "html.parser")
    sonuc = []
    for post in soup.select("div.post"):
        a = post.select_one("h5 a[href*='KampanyaDetay']")
        if not a:
            continue
        metin = bosluk((post.select_one(".short-content") or post).get_text(" "))
        link = requests.compat.urljoin("https://www.kampanyahavuzu.com/", a["href"])
        oge = {
            "uid": "kampanyahavuzu:" + a["href"].rstrip("/").split("/")[-1],
            "kaynak": "kampanyahavuzu",
            "baslik": bosluk(a.get_text()),
            "link": link,
            "detay": True,
        }
        m = re.search(r"tarihleri\s+(\d{2}\.\d{2}\.\d{4})\s*[-–—]\s*(\d{2}\.\d{2}\.\d{4})", metin)
        if m:
            oge["son_katilim"] = tarih_coz(m.group(2))
        m = re.search(r"[Ss]onu[çc][^.]{0,120}?(\d{2}\.\d{2}\.\d{4})\s*tarihinde", metin)
        if m:
            oge["ilan"] = tarih_coz(m.group(1))
        m = re.search(r"Çekiliş[i]?\s+(\d{2}\.\d{2}\.\d{4})", metin)
        if m:
            oge["cekilis"] = tarih_coz(m.group(1))
        m = re.search(r"Çekiliş [Ss]onucunda\s*[;:]?\s*(.+?)(?:hediye edilecektir|verilecektir|\.\s)", metin)
        if m:
            oge["odul"] = bosluk(m.group(1)).strip(" ;,")[:120]
        oge["katilim"] = harcama_bul(metin)
        sonuc.append(oge)
    return sonuc


def kaynak_kimkazandi(durum, gorulen):
    taban = "https://www.kimkazandi.com"
    r = getir(taban + "/cekilisler/en-yeniler")
    soup = BeautifulSoup(r.text, "html.parser")
    sonuc = []
    for item in soup.select("div.item"):
        h4 = item.select_one("a[href^='/kampanya/'] h4")
        if not h4:
            continue
        href = h4.find_parent("a")["href"]
        bilgiler = [bosluk(s.get_text()) for s in item.select("span.date")]
        katilim = bilgiler[2] if len(bilgiler) > 2 else None
        if katilim and katilim.lower() == "bedava":
            katilim = "ücretsiz"
        elif katilim:
            katilim = f"{katilim} harcama"
        sonuc.append({
            "uid": "kimkazandi:" + href.rstrip("/").split("/")[-1],
            "kaynak": "kimkazandi",
            "baslik": bosluk(h4.get_text()),
            "link": taban + href,
            "odul": (f"toplam {bilgiler[1]}" if len(bilgiler) > 1 else None),
            "katilim": katilim,
        })
    for o in [o for o in sonuc if o["uid"] not in gorulen["ogeler"]][:MAX_DETAY]:
        time.sleep(BEKLE)
        try:
            metin = bosluk(BeautifulSoup(getir(o["link"]).text, "html.parser").get_text(" "))
        except Exception as e:
            durum.setdefault("uyari", []).append(f"detay {o['link']}: {e}")
            continue
        for alan, etiket in (("son_katilim", "Son Katılım Tarihi"), ("cekilis", "Çekiliş Tarihi"), ("ilan", "İlan Tarihi")):
            m = re.search(etiket + r"\s*:\s*(\d{2}-\d{2}-\d{4})", metin)
            if m:
                o[alan] = tarih_coz(m.group(1))
        o["detay"] = True
    return sonuc


def kaynak_markampanya(durum, gorulen):
    r = getir("https://www.markampanya.com/kategori/cekilisler/feed/")
    kok = ET.fromstring(r.content)
    sonuc = []
    for item in kok.iter("item"):
        link = (item.findtext("link") or "").strip()
        baslik = bosluk(item.findtext("title"))
        if not link or not baslik:
            continue
        m = re.search(r"/(\d+)/?$", link)
        aciklama = BeautifulSoup(item.findtext("description") or "", "html.parser").get_text(" ")
        aciklama = re.split(r"The post ", aciklama)[0]
        yayin = None
        try:
            yayin = parsedate_to_datetime(item.findtext("pubDate")).date().isoformat()
        except Exception:
            pass
        sonuc.append({
            "uid": "markampanya:" + (m.group(1) if m else link),
            "kaynak": "markampanya",
            "baslik": re.split(r"\s*:\s*", baslik)[0],
            "link": link,
            "katilim": harcama_bul(aciklama),
            "yayin": yayin,
            "detay": True,
        })
    return sonuc


KAYNAKLAR = [
    ("cekilisevi", kaynak_cekilisevi),
    ("kampanyahavuzu", kaynak_kampanyahavuzu),
    ("kimkazandi", kaynak_kimkazandi),
    ("markampanya", kaynak_markampanya),
]


# ----------------------------------------------------------------- ana akis
def yukle_gorulen():
    try:
        g = json.loads(GORULEN.read_text(encoding="utf-8"))
    except Exception:
        g = {}
    g.setdefault("ogeler", {})
    g.setdefault("ilk_calisma", {})
    return g


def yukle_gizle():
    if not GIZLE.exists():
        return []
    satirlar = GIZLE.read_text(encoding="utf-8").splitlines()
    return [sade(s.strip()) for s in satirlar if s.strip() and not s.strip().startswith("#")]


def kisa(o):
    return {k: o.get(k) for k in ("baslik", "odul", "katilim", "son_katilim", "cekilis", "ilan", "link", "kaynak") if o.get(k)}


def gun_farki(t):
    return (date.fromisoformat(t) - BUGUN).days


def tr_tarih(t):
    return date.fromisoformat(t).strftime("%d.%m") if t else "?"


def main(kaynaklar=KAYNAKLAR):
    gorulen = yukle_gorulen()
    gizle = yukle_gizle()
    durumlar, bugun_yeni = {}, []

    for ad, fonk in kaynaklar:
        durum = {}
        try:
            ogeler = fonk(durum, gorulen)
            durum["durum"] = "ok"
            durum["oge"] = len(ogeler)
        except Exception as e:
            durum["durum"] = f"hata: {type(e).__name__}: {str(e)[:150]}"
            durumlar[ad] = durum
            print(f"[{ad}] {durum['durum']}", file=sys.stderr)
            continue

        ilk = ad not in gorulen["ilk_calisma"]
        yeni_say = 0
        for o in ogeler:
            eski = gorulen["ogeler"].get(o["uid"])
            if eski:
                # bilgileri tazele (detay sonradan geldiyse), ilk gorulmeyi koru
                for k, v in o.items():
                    if v not in (None, ""):
                        eski[k] = v
                eski["son_gorulme"] = BUGUN.isoformat()
                continue
            o["ilk_gorulme"] = BUGUN.isoformat()
            o["son_gorulme"] = BUGUN.isoformat()
            o["gizli"] = gizli_mi(o, gizle)
            # baska siteden ayni cekilis daha once geldiyse yeni sayma
            kopya = any(
                ayni_mi(o, e) and e["uid"] != o["uid"]
                for e in gorulen["ogeler"].values()
                if e.get("ilk_gorulme", "") >= (BUGUN - timedelta(days=60)).isoformat()
            )
            o["kopya"] = kopya
            # cekilisevi ilk calismada tum aktif listeyi (~80) "yeni" saymasin
            o["taban"] = ilk and ad == "cekilisevi"
            gorulen["ogeler"][o["uid"]] = o
            if not (o["gizli"] or kopya or o["taban"]):
                bugun_yeni.append(o)
                yeni_say += 1
        gorulen["ilk_calisma"][ad] = gorulen["ilk_calisma"].get(ad) or BUGUN.isoformat()
        durum["yeni"] = yeni_say
        if ilk and ad == "cekilisevi":
            durum["not"] = "ilk çalışma: aktif liste kaydedildi, yarından itibaren yeniler gelir"
        durumlar[ad] = durum

    # gizle.txt sonradan degistiyse eski kayitlari da guncelle
    for o in gorulen["ogeler"].values():
        o["gizli"] = gizli_mi(o, gizle)

    # eski kayitlari temizle
    sinir = (BUGUN - timedelta(days=SAKLAMA_GUN)).isoformat()
    gorulen["ogeler"] = {k: v for k, v in gorulen["ogeler"].items() if v.get("son_gorulme", "9") >= sinir}

    tum = list(gorulen["ogeler"].values())
    hafta_sinir = (BUGUN - timedelta(days=6)).isoformat()
    hafta_yeni = [o for o in tum if o.get("ilk_gorulme", "") >= hafta_sinir
                  and not (o.get("gizli") or o.get("kopya") or o.get("taban"))]
    # detayli kaynaklar once gelsin; markampanya kopyalari sonra elenir
    hafta_yeni.sort(key=lambda o: (o.get("kaynak") == "markampanya", o.get("ilk_gorulme", "")))
    tekil = []
    for o in hafta_yeni:
        if not any(ayni_mi(o, t) for t in tekil):
            tekil.append(o)
    hafta_yeni = sorted(tekil, key=lambda o: o.get("ilk_gorulme", ""), reverse=True)
    # ayni calismada birden cok siteden gelen kopyalari bugunun listesinden de ayikla
    bugun_tekil = []
    for o in sorted(bugun_yeni, key=lambda o: o.get("kaynak") == "markampanya"):
        if not any(ayni_mi(o, t) for t in bugun_tekil):
            bugun_tekil.append(o)
    bugun_yeni = bugun_tekil

    son_gun = []
    for o in tum:
        t = o.get("son_katilim")
        if not t or o.get("gizli"):
            continue
        if 0 <= gun_farki(t) <= 7 and not any(ayni_mi(o, s) for s in son_gun):
            son_gun.append(o)
    son_gun.sort(key=lambda o: o["son_katilim"])

    rapor = {
        "guncellendi": datetime.now(TR).isoformat(timespec="minutes"),
        "bugun_yeni": [kisa(o) for o in bugun_yeni],
        "hafta_yeni": [kisa(o) | {"ilk_gorulme": o["ilk_gorulme"]} for o in hafta_yeni[:HAFTA_SINIRI]],
        "son_7_gun": [kisa(o) | {"kalan_gun": gun_farki(o["son_katilim"])} for o in son_gun],
        "kaynaklar": durumlar,
        "not": "Gizlenenler gizle.txt'den gelir. Farklı sitelerdeki aynı çekiliş bir kez gösterilir.",
    }

    md = [f"# Çekiliş raporu — {BUGUN.strftime('%d.%m.%Y')}", ""]
    md.append(f"## Bugün yeni ({len(bugun_yeni)})")
    if not bugun_yeni:
        md.append("- Yeni çekiliş yok.")
    for o in bugun_yeni[:MD_YENI_SATIR]:
        parca = [f"[{o['baslik']}]({o['link']})"]
        if o.get("odul"):
            parca.append(o["odul"][:60])
        if o.get("katilim"):
            parca.append(o["katilim"])
        parca.append(f"son: {tr_tarih(o.get('son_katilim'))}")
        md.append("- " + " — ".join(parca))
    if len(bugun_yeni) > MD_YENI_SATIR:
        md.append(f"- …ve {len(bugun_yeni) - MD_YENI_SATIR} tane daha (rapor.json)")
    md += ["", f"## Son katılımına 7 gün kalanlar ({len(son_gun)})"]
    if not son_gun:
        md.append("- Yok.")
    for o in son_gun[:MD_SON_GUN_SATIR]:
        md.append(f"- [{o['baslik']}]({o['link']}) — son: {tr_tarih(o['son_katilim'])} ({gun_farki(o['son_katilim'])} gün)")
    md += ["", "Kaynaklar: " + ", ".join(f"{k} {'✓' if v['durum'] == 'ok' else '✗'}" for k, v in durumlar.items())]

    GORULEN.write_text(json.dumps(gorulen, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    RAPOR_JSON.write_text(json.dumps(rapor, ensure_ascii=False, indent=1), encoding="utf-8")
    RAPOR_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    SON_CALISMA.write_text(datetime.now(TR).isoformat(timespec="seconds") + "\n", encoding="utf-8")

    bildir(bugun_yeni)
    print("\n".join(md))
    # hicbir kaynak calismadiysa Actions'ta kirmizi gorunsun
    if durumlar and all(v["durum"] != "ok" for v in durumlar.values()):
        sys.exit(1)


def bildir(yeniler):
    konu = os.environ.get("NTFY_TOPIC", "").strip()
    if not konu or not yeniler:
        return
    govde = "\n".join(f"• {o['baslik']}" for o in yeniler[:6])
    if len(yeniler) > 6:
        govde += f"\n…ve {len(yeniler) - 6} tane daha"
    basliklar = {"Title": f"Cekilis botu: {len(yeniler)} yeni", "Tags": "gift"}
    if REPO:
        basliklar["Click"] = f"https://github.com/{REPO}/blob/main/rapor.md"
    try:
        requests.post(f"https://ntfy.sh/{konu}", data=govde.encode("utf-8"), headers=basliklar, timeout=20)
    except Exception as e:
        print(f"ntfy gonderilemedi: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
