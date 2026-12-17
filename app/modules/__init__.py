"""NACHTKLAUE security modules package.

Each module exposes:
- MODULE: str        (task-engine handler key)
- _handler(task_id, payload): callable used by the TaskEngine
- *_scan/_* functions used by the routers

Modules gate on the presence of the underlying tool and report honestly when
a capability requires a binary that is not installed (see Tool Manager).
"""
