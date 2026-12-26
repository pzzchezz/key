# PUXXZA ECU — Activation Worker

เซิร์ฟเวอร์ยืนยันคีย์ + ผูกเครื่อง (device binding) + เก็บ IP บน Cloudflare Workers (ฟรี)

## ติดตั้งครั้งแรก

```bash
cd worker
npm i -g wrangler            # ครั้งแรกครั้งเดียว
wrangler login              # เข้าบัญชี Cloudflare

# 1) สร้าง KV เก็บสถานะคีย์
wrangler kv namespace create ACT
#   → เอา id ที่ได้ไปใส่ใน wrangler.toml (ช่อง PUT_KV_ID_HERE)

# 2) ใส่ public key (จาก Key Studio แท็บ "ตั้งค่า" → คัดลอก Public)
#    วางแทน PUT_PUBLIC_KEY_HERE ใน wrangler.toml

# 3) ตั้งรหัสลับแอดมิน (สำหรับ revoke/reset/ดูสถานะ)
wrangler secret put ADMIN_TOKEN
#   แล้วพิมพ์รหัสที่ตั้งเอง

# 4) deploy
wrangler deploy
```

เสร็จแล้วจะได้ URL แบบ `https://puxxza-activation.<ชื่อ>.workers.dev`
เอา URL นี้ไปใส่ในแอป (ไฟล์ `EcuGuard.kt` → `ACTIVATION_URL`)

## Endpoints

| method | path | body | ใช้ทำอะไร |
|---|---|---|---|
| POST | `/activate` | `{key, device, app}` | ลงทะเบียนเครื่อง / ตรวจสิทธิ์ตอนใส่คีย์ |
| POST | `/check` | `{key, device}` | heartbeat เช็ค revoke/หมดอายุ (แอปเรียกเป็นระยะ) |
| POST | `/admin/revoke` | `{id, token}` | ยกเลิกคีย์ |
| POST | `/admin/reset` | `{id, token}` | ล้างรายการเครื่อง (ให้ผูกใหม่) |
| GET | `/admin/key?id=..&token=..` | — | ดูเครื่อง + IP ของคีย์ |

## หมายเหตุ
- **enforce จำนวนเครื่องด้วย `device` (deviceId)** เป็นหลัก — เครื่องใหม่เกิน `md` จะถูกปฏิเสธ
- **IP เก็บไว้ดู/ติดตาม** ไม่ได้ใช้ล็อก (เพราะ IP บ้าน/มือถือเปลี่ยนบ่อย จะล็อกผิดตัว)
- คีย์ verify ด้วยลายเซ็น ECDSA — server แก้ค่าในคีย์ไม่ได้ ปลอมไม่ได้
- ถ้า server ล่ม แอปยัง fallback ตรวจ **วันหมดอายุ** จากคีย์แบบออฟไลน์ได้ (แต่จะนับเครื่องไม่ได้)
