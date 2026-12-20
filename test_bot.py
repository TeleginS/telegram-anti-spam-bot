"""Offline moderation tests with real Telegram message types and an in-memory database."""

import base64
import json
import unittest
from io import BytesIO
from unittest.mock import AsyncMock, patch

import httpx
from aiogram import Bot
from aiogram.types import Message
from PIL import Image

import bot


def message(**fields):
    return Message.model_validate({
        "message_id": 42, "date": 1, "chat": {"id": -1, "type": "supergroup"},
        "from": {"id": 7, "first_name": "Test", "is_bot": False}, **fields,
    })


def sticker(**fields):
    return message(sticker={
        "file_id": "original", "file_unique_id": "s", "type": "regular",
        "width": 512, "height": 512, "is_animated": False, "is_video": False, **fields,
    })


VOICE = message(voice={"file_id": "voice", "file_unique_id": "v", "duration": 3})
THUMB = {"file_id": "preview", "file_unique_id": "t", "width": 128, "height": 96}


def picture(fmt="WEBP", size=(512, 512)):
    buf = BytesIO()
    Image.new("RGB", size, "red").save(buf, fmt)
    return buf.getvalue()


class ModerationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.telegram = AsyncMock(spec=Bot)
        self.telegram.get_chat_administrators.return_value = []
        self.cas = False
        self.scores = {}
        self.models = []
        self.clef_status = 200
        self.jev_status = 200
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.respond))
        self.addAsyncCleanup(client.aclose)
        self.enterContext(patch.multiple(
            bot, create=True, http=client, DB_PATH=":memory:", DRY_RUN=True, ADMIN_IDS={99},
            CAS_API_KEY="test", admin_cache={}, cas_cache={}, profile_cache={}, clef_paused_until=0,
            fetch_profile=AsyncMock(return_value={}),
        ))
        self.enterContext(patch.object(bot, "db", bot.open_db(), create=True))
        self.addCleanup(bot.db.close)

    def respond(self, request):
        if request.method == "GET":
            if self.cas is None:
                raise httpx.TimeoutException("CAS timeout")
            return httpx.Response(200, json={"ok": self.cas})
        body = json.loads(request.content)
        self.models.append(body)
        status = self.clef_status if str(request.url) == bot.CLEF_URL else self.jev_status
        if status != 200:
            return httpx.Response(status)
        return httpx.Response(200, json={"answers": {q: self.scores.get(q, 0) for q in body["questions"]}})

    def actions(self):
        return bot.db.execute("SELECT source, action FROM actions ORDER BY id").fetchall()

    def tearDown(self):
        self.telegram.delete_message.assert_not_called()
        self.telegram.ban_chat_member.assert_not_called()

    async def test_cas_precedes_media_selection(self):
        self.cas = True
        for msg in (VOICE, sticker()):
            await bot.moderate(msg, self.telegram, edited=False)
        self.assertEqual(self.actions(), [("CAS", "ban (dry-run)")] * 2)
        self.assertEqual(self.telegram.send_message.await_count, 2)
        self.telegram.download.assert_not_called()
        bot.fetch_profile.assert_not_called()
        self.assertFalse(self.models)

    async def test_static_stickers(self):
        data = picture()
        for score in (0, 0.95):
            self.scores = {"image_ad": score}
            self.telegram.download.return_value = BytesIO(data)
            await bot.moderate(sticker(thumbnail=THUMB), self.telegram, edited=False)
            self.telegram.download.assert_awaited_with("original")
            body = self.models[-1]
            self.assertIn("image_ad", body["questions"])
            self.assertIn("image_scam", body["questions"])
            self.assertNotIn("generic", body["questions"])
            self.assertEqual(body["images"], ["data:image/webp;base64," + base64.b64encode(data).decode()])
        self.assertEqual(self.actions(), [("clef-flash", "pass"), ("clef-flash", "delete (dry-run)")])
        self.assertEqual(bot.member(-1, 7), (1, False))
        self.telegram.send_message.assert_awaited_once()
        admin, report = self.telegram.send_message.await_args.args
        self.assertEqual(admin, 99)
        self.assertIn("картинка: реклама", report)
        self.assertIn("[стикер]", report)
        text, answers = bot.db.execute("SELECT text, answers FROM actions ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(text, "[стикер]")
        self.assertEqual(json.loads(answers)["image_ad"], 0.95)

    async def test_animated_and_video_thumbnails(self):
        for kind, fmt in (("is_animated", "WEBP"), ("is_video", "JPEG")):
            data = picture(fmt, (128, 96))
            self.telegram.download.return_value = BytesIO(data)
            await bot.moderate(sticker(**{kind: True}, thumbnail=THUMB), self.telegram, edited=False)
            self.telegram.download.assert_awaited_with("preview")
            self.assertEqual(self.models[-1]["images"], [
                f"data:image/{fmt.lower()};base64," + base64.b64encode(data).decode()])
        self.assertEqual(bot.member(-1, 7), (2, False))

    async def test_jev_gets_image_during_clef_limit(self):
        self.clef_status = 429
        self.scores = {"image_scam": 1, "lure_private": 1}
        self.enterContext(self.assertLogs("antispam", "WARNING"))
        cases = [(sticker(), picture()), (sticker(is_video=True, thumbnail=THUMB), picture("JPEG", (128, 96)))]
        for msg, data in cases:
            self.telegram.download.return_value = BytesIO(data)
            await bot.moderate(msg, self.telegram, edited=False)
            body = self.models[-1]
            ref = json.loads(body["state"])["message"]["image"]
            asset = body["assets"][ref]
            self.assertEqual(asset["format"], "png")
            with Image.open(BytesIO(base64.b64decode(asset["data_base64"]))) as img:
                self.assertEqual(img.format, "PNG")
                self.assertTrue(280 <= min(img.size) <= max(img.size) <= 1568)
        self.assertEqual(self.actions(), [("jev", "ban (dry-run)")] * 2)
        self.assertEqual(self.telegram.send_message.await_count, 2)

    async def test_jev_conversion_failure_does_not_fall_back_to_profile(self):
        self.clef_status = 503
        self.telegram.download.return_value = BytesIO(picture())
        with (
            patch.object(bot.Image, "as_jev_png", side_effect=ValueError("conversion failed")),
            self.assertLogs("antispam", "WARNING") as logs,
        ):
            await bot.moderate(sticker(), self.telegram, edited=False)
        self.assertIn("conversion failed", " ".join(logs.output))
        self.assertEqual(len(self.models), 1)
        self.assertFalse(self.actions())
        self.assertEqual(bot.member(-1, 7), (0, False))

    async def test_missing_or_unreadable_sticker(self):
        self.telegram.download.side_effect = [OSError("download failed"), BytesIO(b""), BytesIO(b"broken")]
        for msg, reason in [(sticker(is_animated=True), "thumbnail"),
                            (sticker(file_size=5 << 20), "exceeds Clef limits"),
                            (sticker(), "download failed"), (sticker(), "empty"),
                            (sticker(), "cannot download or read")]:
            with self.assertLogs("antispam", "WARNING") as logs:
                await bot.moderate(msg, self.telegram, edited=False)
            self.assertIn(reason, " ".join(logs.output))
        self.assertFalse(self.models)
        self.assertEqual(bot.member(-1, 7), (0, False))
        self.assertFalse(self.actions())

    async def test_both_models_unavailable(self):
        self.telegram.download.return_value = BytesIO(picture())
        self.clef_status = self.jev_status = 503
        with self.assertLogs("antispam", "WARNING") as logs:
            await bot.moderate(sticker(), self.telegram, edited=False)
        self.assertIn("jev failed", " ".join(logs.output))
        self.assertEqual(len(self.models), 2)
        self.assertFalse(self.actions())
        self.assertEqual(bot.member(-1, 7), (0, False))

    async def test_caption_still_checked_if_photo_download_fails(self):
        self.telegram.download.side_effect = OSError("download failed")
        msg = message(photo=[THUMB], caption="Подпись")
        with self.assertLogs("antispam", "WARNING"):
            await bot.moderate(msg, self.telegram, edited=False)
            self.scores = {"phishing": 1}
            await bot.moderate(msg, self.telegram, edited=False)
        self.assertEqual(len(self.models), 2)
        self.assertEqual(self.actions(), [("clef-flash", "ban (dry-run)")])
        self.assertEqual(bot.member(-1, 7), (0, False))

    async def test_normal_photo_with_caption(self):
        self.telegram.download.return_value = BytesIO(picture("JPEG", (128, 96)))
        await bot.moderate(message(photo=[THUMB], caption="Привет"), self.telegram, edited=False)
        body = self.models[0]
        self.assertIn("generic", body["questions"])
        self.assertIn("image_ad", body["questions"])
        self.assertEqual(json.loads(body["state"])["message"]["text"], "Привет")
        self.assertEqual(bot.member(-1, 7), (1, False))

    async def test_exempt_authors(self):
        for msg in (message(sender_chat={"id": -2, "type": "channel"}), message(is_automatic_forward=True),
                    message(**{"from": {"id": 7, "first_name": "Bot", "is_bot": True}})):
            await bot.moderate(msg, self.telegram, edited=False)
        with patch.object(bot, "is_admin", return_value=True):
            await bot.moderate(sticker(), self.telegram, edited=False)
        bot.set_trusted(-1, 7)
        await bot.moderate(sticker(), self.telegram, edited=False)
        self.assertFalse(bot.cas_cache)
        self.telegram.download.assert_not_called()
        self.assertFalse(self.actions())

    async def test_cas_outage_and_normal_messages(self):
        self.cas = None
        with self.assertLogs("antispam", "WARNING") as logs:
            await bot.moderate(message(text="Привет"), self.telegram, edited=False)
        self.assertIn("CAS timeout", " ".join(logs.output))
        self.assertIn("generic", self.models[0]["questions"])
        self.assertNotIn("images", self.models[0])
        self.cas = False
        await bot.moderate(message(text="Правка"), self.telegram, edited=True)
        await bot.moderate(VOICE, self.telegram, edited=False)
        self.assertEqual(self.actions(), [("clef-flash", "pass")] * 2)
        self.assertEqual(bot.member(-1, 7), (1, False))
