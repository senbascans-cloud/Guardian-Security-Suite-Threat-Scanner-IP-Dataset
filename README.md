# Guardian Security Suite — Threat & Scanner IP Dataset

> **Guardian Security Suite — Engellenen Saldırı IP Kara Listesi (Tescil: 2026/18898)**  
> **Şenbaş Yazılım (`senbasyazilim.com.tr`) — Guardian Security Suite Tehdit İstihbaratı IP Veri Seti**

[![Eser Sahibi](https://img.shields.io/badge/Eser%20Sahibi-Can%20%C5%9Eenba%C5%9F-0284c7.svg)](https://senbasyazilim.com.tr)
[![T.C. Kültür ve Turizm Bakanlığı](https://img.shields.io/badge/Tescil%20No-2026%2F18898-0f172a.svg)](#resmi-eser-ve-telif-bilgileri)
[![Veri Formatı](https://img.shields.io/badge/Format-JSON-22d3ee.svg)](./guardian_ip_blacklist.json)
[![Kapsam](https://img.shields.io/badge/D%C3%B6nem-Eyl%C3%BCl%20--%20Kas%C4%B1m%202026-e11d48.svg)](#veri-seti-%C3%B6zeti)

---

## Genel Bakış

Bu depo, **Can Şenbaş** tarafından geliştirilen ve **T.C. Kültür ve Turizm Bakanlığı Telif Hakları Genel Müdürlüğü** tarafından **2026/18898** numarası ile kayıt-tescil altına alınan **Guardian Security Suite** güvenlik duvarının, **Şenbaş Yazılım (`senbasyazilim.com.tr`)** üretim altyapısında tespit edip engellediği dış kaynaklı siber saldırı ve otomatik tarama girişimlerinden derlenen açık tehdit istihbaratı (OSINT) IP veri setini içerir.

Veri seti; güvenlik araştırmacıları, sistem yöneticileri, WAF/IPS geliştiricileri ve siber tehdit istihbaratı analizleri için gerçek dünya tarama davranışlarını, hedef alınan hassas yolları ve saldırı imzalarını şeffaf bir JSON şemasıyla sunar.

---

## Veri Seti Özeti

* **Korunan Alan Adı:** `senbasyazilim.com.tr`
* **Gözlem Dönemi:** 4 Eylül 2026 – 29 Kasım 2026
* **Toplam Engellenen Dış İstek:** `93`
* **Tekil Kara Liste IP Sayısı:** `54`
* **Engelleme Başarı Oranı:** `%100` (Sıfır kesinti ve sıfır veri sızıntısı)

### Tehdit Kategorileri

| Tehdit Türü | Engellenen İstek | Açıklama ve Öne Çıkan Hedefler |
| :--- | :---: | :--- |
| **`CMS_PROBING_ATTACK`** | **53** | WordPress dizin/eklenti keşfi (`/wp-login.php`, `/wp-includes/js/jquery/jquery.js`, `wlwmanifest.xml`, `/wp-content/plugins/plugins/cache.php`) ile kritik yapılandırma dosyası (`/.env`, `/.git/config`) okuma denemeleri. |
| **`SECURITY_SCANNER_BOT`** | **40** | `Go-http-client/1.1`, `Go-http-client/2.0` ve `python-requests/2.34.2` tabanlı otomatik keşif botları ile bilinen PHP *webshell* / arka kapı yollarına (`alfa.php`, `Nx.php`, `fmadmin.php`, `403x.php` vb.) yönelik toplu taramalar. |

### Veri Hijyeni ve Metodoloji
* Ham güvenlik duvarı kayıtları içinden yetkili yönetici paneli (`POST /admin/...`) üzerinde gerçekleştirilen dahili penetrasyon/güvenlik testleri ayrıştırılmış ve veri seti dışında bırakılmıştır.
* Listelenen tüm IP adresleri yalnızca dış kaynaklı yetkisiz erişim, zafiyet taraması ve bot keşif trafiğine aittir.

---

## Öne Çıkan Saldırgan Kaynaklar

| IP Adresi | Engelleme | Risk Seviyesi | Tespit Edilen Davranış |
| :--- | :---: | :---: | :--- |
| `199.235.134.208` | 17 | `high` | 29 Eylül 2026 tarihinde 4 saniye içinde 17 ardışık PHP *webshell* / arka kapı taraması (`Go-http-client/1.1`) |
| `34.61.23.52` | 9 | `high` | 9 farklı alt dizinde eşzamanlı `wlwmanifest.xml` CMS keşif taraması |
| `54.226.26.241` | 5 | `high` | Farklı tarihlerde tekrarlayan `Go-http-client/1.1` kök dizin taramaları |
| `3.94.137.21` | 4 | `high` | Tekrarlayan `Go-http-client/1.1` otomatik keşif istekleri |
| `34.124.228.234` | 2 | `high` | Kaynak kodu ve yapılandırma sızıntısı hedefleyen `/.git/config` erişim girişimi |
| `209.87.164.207` | 1 | `high` | Ortam değişkenlerini hedefleyen `/.env` erişim girişimi |
| `5.27.13.218` | 1 | `high` | `KuvarsAntiBug/3.0` imzasıyla `/.env` erişim girişimi |

---

## Depo Yapısı ve JSON Şeması

```text
Guardian-Security-Suite-Threat-Scanner-IP-Dataset/
├── README.md                     # Dokümantasyon ve tehdit analizi özeti
└── guardian_ip_blacklist.json    # Yapılandırılmış IP kara liste ve olay veri seti
```

### `guardian_ip_blacklist.json` Yapısı

Dosya üç ana bölümden oluşur:

1. **`metadata`**: Eser sahibi, T.C. Kültür ve Turizm Bakanlığı kayıt-tescil numarası, korunan alan adı, tarih aralığı ve özet sayaçlar.
2. **`blacklist_ips`**: Güvenlik duvarı (WAF), Nginx, Apache veya `iptables`/`ipset` kurallarına doğrudan aktarılabilen sade IPv4 dizisi.
3. **`blacklist`**: Her bir IP adresi için risk seviyesi (`high`, `medium`, `low`), toplam engellenen istek sayısı, `first_seen` / `last_seen` zaman damgaları, hedef URI'ler, `User-Agent` bilgileri ve tüm olay geçmişini (`events`) içeren ayrıntılı kayıt listesi.

---

## Hızlı Kullanım Örnekleri

### Python ile Kara Liste IP'lerini Okuma

```python
import json

with open("guardian_ip_blacklist.json", "r", encoding="utf-8") as f:
    dataset = json.load(f)

print(f"Kaynak: {dataset['metadata']['source']}")
print(f"Toplam Kara Liste IP: {dataset['metadata']['total_unique_blacklisted_ips']}")

# Yüksek riskli IP adreslerini filtrele
high_risk_ips = [
    entry["ip"] for entry in dataset["blacklist"] if entry["severity"] == "high"
]
print("Yüksek Riskli IP'ler:", high_risk_ips)
```

### `jq` ile Düz IP Listesi Çıkarma (WAF / Firewall Entegrasyonu)

```bash
jq -r '.blacklist_ips[]' guardian_ip_blacklist.json > blacklist_ips.txt
```

---

## Resmi Eser ve Telif Bilgileri

* **Eser Adı:** Guardian Security Suite
* **Türü:** Bilgisayar Programı, Veritabanı
* **Asıl Eser Sahibi:** Can Şenbaş
* **Kurumsal Altyapı:** Şenbaş Yazılım — [senbasyazilim.com.tr](https://senbasyazilim.com.tr)
* **Kayıt-Tescil Kurumu:** T.C. Kültür ve Turizm Bakanlığı — Telif Hakları Genel Müdürlüğü
* **Kayıt-Tescil No:** `2026/18898`
* **Kayıt-Tescil Tarihi:** `05.06.2026`
* **Doğrulama Kodu:** `40673b17-decd-4ec9-af13-a414394dd95f`

---

## Sorumluluk Reddi (Disclaimer)

Bu veri seti yalnızca savunma amaçlı siber güvenlik araştırmaları, tehdit istihbaratı ve ağ koruma kurallarının güçlendirilmesi amacıyla paylaşılmıştır. Listelenen IP adreslerinin bir kısmı bulut bilişim sağlayıcılarına veya dinamik IP havuzlarına ait olabileceğinden, üretim ortamlarında kalıcı engelleme uygulanmadan önce kurum içi erişim politikalarınızla karşılaştırmanız önerilir.
