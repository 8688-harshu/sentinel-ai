import asyncio
import json
import logging
import redis.asyncio as redis
from typing import Callable, Awaitable, Dict, List, Any

# Configure Logging
logger = logging.getLogger("EventBus")
logging.basicConfig(level=logging.INFO)

class EventBus:
    """
    Async Event Bus using Redis Pub/Sub for distributed communication.
    Allows services (API, Brain, Agents) to communicate in real-time.
    """
    def __init__(self, redis_url: str = "redis://localhost:6379"):
        self.redis_url = redis_url
        self.pub_conn = None
        self.sub_conn = None
        self.pubsub = None
        self.subscriptions: Dict[str, List[Callable[[dict], Awaitable[None]]]] = {}
        self.is_running = False

    async def connect(self):
        """Initializes Redis connections with silent in-memory fallback."""
        try:
            # Quick check if Redis is available
            self.pub_conn = redis.from_url(
                self.redis_url, 
                decode_responses=True,
                socket_connect_timeout=1,
                socket_timeout=1
            )
            await asyncio.wait_for(self.pub_conn.ping(), timeout=1.0)
            
            self.sub_conn = redis.from_url(
                self.redis_url, 
                decode_responses=True,
                socket_connect_timeout=1,
                socket_timeout=1
            )
            self.pubsub = self.sub_conn.pubsub()
            self.is_running = True
            logger.info("EventBus Connected to Redis.")
            asyncio.create_task(self._listener_loop())
        except Exception:
            self.pub_conn = None
            self.sub_conn = None
            self.pubsub = None
            self.is_running = True # Still run for local fallback
            logger.info("EventBus: Using in-memory mode.")

    async def publish(self, topic: str, message: Dict[str, Any]):
        """Publishes a message to a topic (Redis + Local)."""
        if not self.is_running:
            return

        # 1. Try Redis
        if self.pub_conn:
            try:
                payload = json.dumps(message)
                await self.pub_conn.publish(topic, payload)
            except Exception as e:
                logger.error(f"Redis Publish Error: {e}")

        # 2. ALWAYS Trigger Local Handlers (Immediate fallback)
        if topic in self.subscriptions:
            for handler in self.subscriptions[topic]:
                try:
                    # Run in background to not block the publisher
                    asyncio.create_task(handler(message))
                except Exception as e:
                    logger.error(f"Local Handler Error ({topic}): {e}")

    async def subscribe(self, topic: str, handler: Callable[[dict], Awaitable[None]]):
        """Subscribes a handler function to a topic."""
        if topic not in self.subscriptions:
            self.subscriptions[topic] = []
        
        self.subscriptions[topic].append(handler)
        
        if self.pubsub:
            try:
                await self.pubsub.subscribe(topic)
                logger.info(f"Subscribed to Redis Channel: {topic}")
            except Exception as e:
                logger.error(f"Redis Subscribe Error: {e}")

    async def _listener_loop(self):
        """Background loop for Redis messages."""
        if not self.pubsub: return
        while self.is_running:
            try:
                message = await self.pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if message:
                    channel = message['channel']
                    data = json.loads(message['data'])
                    if channel in self.subscriptions:
                        for handler in self.subscriptions[channel]:
                            await handler(data)
                await asyncio.sleep(0.01)
            except Exception as e:
                if self.is_running:
                    logger.debug(f"Redis Listener Loop: {e}")
                await asyncio.sleep(1)


    async def close(self):
        self.is_running = False
        if self.pubsub:
            await self.pubsub.close()
        if self.pub_conn:
            await self.pub_conn.close()
        if self.sub_conn:
            await self.sub_conn.close()
        logger.info("EventBus Closed.")

# Singleton Instance (to be initialized by app)
bus = EventBus()
