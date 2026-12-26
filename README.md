# PUXXZA · Key System

ระบบ license + OTA ของ PUXXZA ECU (แยกจาก repo แอป `pzzchezz/-ECU`)

## โครงสร้าง
| ไฟล์ | หน้าที่ |
|---|---|
| `index.html` | เว็บ **Key Studio** (ล็อกด้วยรหัส AES) — สร้าง/จัดการคีย์ |
| `update.json` | ข้อมูล **OTA** ให้แอปเช็กเวอร์ชันใหม่ |
| `worker/` | **Cloudflare Worker** — ผูกเครื่อง/IP + enforce จำนวนเครื่อง |

## GitHub Pages
เปิดที่ Settings → Pages → Deploy from branch `main` → `/` (root)

- เว็บสร้างคีย์: `https://pzzchezz.github.io/key/`
- OTA: `https://pzzchezz.github.io/key/update.json`

## Worker (deploy)
```bash
cd worker
wrangler login
wrangler kv namespace create ACT     # เอา id ใส่ wrangler.toml
wrangler secret put ADMIN_TOKEN
wrangler deploy                       # ได้ url -> ใส่ EcuGuard.ACTIVATION_URL ในแอป
```

## หมายเหตุ
- repo นี้ public -> Pages ฟรี แต่ **private key ไม่เคยอยู่ที่นี่** (อยู่ในเบราว์เซอร์แอดมิน)
- เว็บถูกเข้ารหัส AES-GCM ทั้งหน้า คนไม่รู้รหัสเข้าไม่ได้
- APK ปล่อยที่ Releases ของ repo นี้ (public -> tester โหลดได้)
