#!/usr/bin/env python3
"""
Nostr Bot - Runs continuously on Railway
Replies to "test bot" with "uno bot test complete"
Replies to "cat bot" with a cat image
"""

import asyncio
import hashlib
import json
import os
import secrets
import signal
import sys
import time
from typing import Optional

import aiohttp

# Configuration
RELAYS = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://nostr.wine",
]

CAT_IMAGE_URL = "https://i.natgeofe.com/n/548467d8-c5f1-4551-9f58-6817a8d2c45e/NationalGeographic_2572187_16x9.jpg?w=1200"

# Reconnection settings
RECONNECT_DELAY = 5  # seconds
MAX_RECONNECT_DELAY = 60  # max backoff


class NostrBot:
    """Persistent Nostr bot that monitors for trigger phrases."""

    # secp256k1 curve parameters
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    G = (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    )

    def __init__(self):
        self.running = True
        self.seen_events = set()
        self._load_or_generate_keys()

        # Handle shutdown signals gracefully
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum, frame):
        print(f"\n[INFO] Received signal {signum}, shutting down gracefully...")
        self.running = False

    def _load_or_generate_keys(self):
        """Load existing private key from env or generate a new one."""
        private_key_hex = os.environ.get("NOSTR_PRIVATE_KEY")

        if private_key_hex:
            print("[INFO] Loading private key from NOSTR_PRIVATE_KEY environment variable")
            self.private_key_int = int(private_key_hex, 16) % self.N
        else:
            print("[INFO] Generating new private key (set NOSTR_PRIVATE_KEY env var to persist)")
            self.private_key = secrets.token_bytes(32)
            self.private_key_int = int.from_bytes(self.private_key, 'big') % self.N

        if self.private_key_int == 0:
            self.private_key_int = 1

        self.private_key_hex = format(self.private_key_int, '064x')

        # Derive public key
        self.public_key_point = self._scalar_mult(self.private_key_int, self.G)
        self.public_key_hex = format(self.public_key_point[0], '064x')

        print(f"[INFO] Bot public key: {self.public_key_hex}")

    def _mod_inv(self, a, m):
        if a < 0:
            a = a % m
        g, x, _ = self._extended_gcd(a, m)
        if g != 1:
            raise ValueError("Modular inverse does not exist")
        return x % m

    def _extended_gcd(self, a, b):
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = self._extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    def _point_add(self, p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1

        x1, y1 = p1
        x2, y2 = p2

        if x1 == x2 and y1 != y2:
            return None

        if x1 == x2:
            lam = (3 * x1 * x1 * self._mod_inv(2 * y1, self.P)) % self.P
        else:
            lam = ((y2 - y1) * self._mod_inv(x2 - x1, self.P)) % self.P

        x3 = (lam * lam - x1 - x2) % self.P
        y3 = (lam * (x1 - x3) - y1) % self.P
        return (x3, y3)

    def _scalar_mult(self, k, point):
        result = None
        addend = point
        while k:
            if k & 1:
                result = self._point_add(result, addend)
            addend = self._point_add(addend, addend)
            k >>= 1
        return result

    def _tagged_hash(self, tag, data):
        tag_hash = hashlib.sha256(tag.encode()).digest()
        return hashlib.sha256(tag_hash + tag_hash + data).digest()

    def _sign_schnorr(self, message_bytes):
        d = self.private_key_int
        px, py = self.public_key_point
        if py % 2 != 0:
            d = self.N - d

        aux_rand = secrets.token_bytes(32)
        t = (d ^ int.from_bytes(self._tagged_hash("BIP0340/aux", aux_rand), 'big')).to_bytes(32, 'big')
        rand = self._tagged_hash("BIP0340/nonce", t + px.to_bytes(32, 'big') + message_bytes)
        k = int.from_bytes(rand, 'big') % self.N
        if k == 0:
            raise ValueError("Nonce is zero")

        R = self._scalar_mult(k, self.G)
        if R[1] % 2 != 0:
            k = self.N - k

        e_bytes = self._tagged_hash("BIP0340/challenge", R[0].to_bytes(32, 'big') + px.to_bytes(32, 'big') + message_bytes)
        e = int.from_bytes(e_bytes, 'big') % self.N
        s = (k + e * d) % self.N

        sig = R[0].to_bytes(32, 'big') + s.to_bytes(32, 'big')
        return sig.hex()

    def _create_event(self, kind, content, tags=None):
        if tags is None:
            tags = []

        created_at = int(time.time())

        event_data = [
            0,
            self.public_key_hex,
            created_at,
            kind,
            tags,
            content
        ]

        event_json = json.dumps(event_data, separators=(',', ':'), ensure_ascii=False)
        event_id = hashlib.sha256(event_json.encode()).hexdigest()
        sig = self._sign_schnorr(bytes.fromhex(event_id))

        return {
            "id": event_id,
            "pubkey": self.public_key_hex,
            "created_at": created_at,
            "kind": kind,
            "tags": tags,
            "content": content,
            "sig": sig
        }

    def _create_reply(self, original_event, trigger_type="test"):
        tags = [
            ["e", original_event["id"], "", "reply"],
            ["p", original_event["pubkey"]]
        ]

        if trigger_type == "cat":
            content = f"🐱 Meow! Here's a cat for you!\n\n{CAT_IMAGE_URL}"
            tags.append(["imeta", f"url {CAT_IMAGE_URL}", "m image/jpeg"])
        else:
            content = "uno bot test complete"

        return self._create_event(1, content, tags)

    async def _handle_relay(self, relay_url: str, session: aiohttp.ClientSession):
        """Handle a single relay connection with auto-reconnect."""
        reconnect_delay = RECONNECT_DELAY

        while self.running:
            try:
                print(f"[{relay_url}] Connecting...")
                async with session.ws_connect(
                    relay_url,
                    timeout=aiohttp.ClientTimeout(total=30),
                    heartbeat=30
                ) as ws:
                    print(f"[{relay_url}] Connected!")
                    reconnect_delay = RECONNECT_DELAY  # Reset on successful connection

                    # Subscribe to recent events
                    sub_id = secrets.token_hex(8)
                    sub_filter = {
                        "kinds": [1],
                        "since": int(time.time()) - 60,
                    }
                    await ws.send_json(["REQ", sub_id, sub_filter])

                    async for msg in ws:
                        if not self.running:
                            break

                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._process_message(ws, relay_url, msg.data)
                        elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                            print(f"[{relay_url}] Connection closed/error")
                            break

            except asyncio.CancelledError:
                print(f"[{relay_url}] Task cancelled")
                break
            except Exception as e:
                print(f"[{relay_url}] Error: {str(e)[:100]}")

            if self.running:
                print(f"[{relay_url}] Reconnecting in {reconnect_delay}s...")
                await asyncio.sleep(reconnect_delay)
                reconnect_delay = min(reconnect_delay * 2, MAX_RECONNECT_DELAY)

    async def _process_message(self, ws, relay_url: str, data: str):
        """Process a message from a relay."""
        try:
            parsed = json.loads(data)

            if parsed[0] == "EVENT" and len(parsed) >= 3:
                event = parsed[2]
                event_id = event.get("id", "")
                content = event.get("content", "").lower()

                # Check for trigger phrases
                trigger_type = None
                if "cat bot" in content:
                    trigger_type = "cat"
                elif "test bot" in content:
                    trigger_type = "test"

                if trigger_type and event_id not in self.seen_events:
                    self.seen_events.add(event_id)

                    # Limit seen_events size to prevent memory growth
                    if len(self.seen_events) > 10000:
                        self.seen_events = set(list(self.seen_events)[-5000:])

                    author = event.get("pubkey", "unknown")[:16]
                    print(f"[{relay_url}] Found '{trigger_type} bot' from {author}...")

                    reply = self._create_reply(event, trigger_type)
                    await ws.send_json(["EVENT", reply])

                    if trigger_type == "cat":
                        print(f"[{relay_url}] Replied with cat image! 🐱")
                    else:
                        print(f"[{relay_url}] Replied: uno bot test complete")

            elif parsed[0] == "OK":
                # Event was accepted
                event_id = parsed[1][:16] if len(parsed) > 1 else "?"
                success = parsed[2] if len(parsed) > 2 else True
                if success:
                    print(f"[{relay_url}] Event {event_id}... accepted")
                else:
                    reason = parsed[3] if len(parsed) > 3 else "unknown"
                    print(f"[{relay_url}] Event {event_id}... rejected: {reason}")

        except (json.JSONDecodeError, IndexError, KeyError):
            pass

    async def run(self):
        """Main run loop - connects to all relays and runs forever."""
        print("=" * 60)
        print("Nostr Bot Starting")
        print("=" * 60)
        print(f"Public Key: {self.public_key_hex}")
        print(f"Relays: {', '.join(RELAYS)}")
        print(f"Triggers: 'test bot' -> text reply, 'cat bot' -> cat image")
        print("=" * 60)
        print()

        async with aiohttp.ClientSession() as session:
            tasks = [
                asyncio.create_task(self._handle_relay(relay, session))
                for relay in RELAYS
            ]

            # Wait for shutdown signal
            while self.running:
                await asyncio.sleep(1)

            # Cancel all tasks
            print("[INFO] Cancelling relay connections...")
            for task in tasks:
                task.cancel()

            await asyncio.gather(*tasks, return_exceptions=True)

        print("[INFO] Bot stopped.")


def main():
    bot = NostrBot()
    asyncio.run(bot.run())


if __name__ == "__main__":
    main()
