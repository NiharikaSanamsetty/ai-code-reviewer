"""Small, clean example module."""
import logging

logger = logging.getLogger(__name__)


def add_item(item: str, cart: list[str] | None = None) -> list[str]:
    """Return a new cart with ``item`` added."""
    items = list(cart) if cart is not None else []
    items.append(item)
    return items


def get_user(cursor, user_id: int) -> dict | None:
    """Fetch one user by id using a parameterised query."""
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    if row is None:
        logger.info("user not found: %s", user_id)
        return None
    return row


def average(values: list[float]) -> float:
    """Return the mean of ``values``, or 0.0 for an empty list."""
    if not values:
        return 0.0
    return sum(values) / len(values)
