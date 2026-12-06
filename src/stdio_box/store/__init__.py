"""Box SQLite: audit, status, snapshots, checks, and the profile-link index."""

from stdio_box.store.errors import (
    BindingExists,
    BindingNotFound,
    ProfileExists,
    ProfileInUse,
    ProfileNotFound,
    SecretUnreadable,
    StoreError,
    StoreSchemaNewer,
)

__all__ = [
    "BindingExists",
    "BindingNotFound",
    "ProfileExists",
    "ProfileInUse",
    "ProfileNotFound",
    "SecretUnreadable",
    "StoreError",
    "StoreSchemaNewer",
]
