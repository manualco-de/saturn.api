# Each feature adds its models import here so Alembic autogenerate sees them.
from app.auth import models as auth_models  # noqa: F401
from app.checks import models as checks_models  # noqa: F401
from app.enquiries import models as enquiries_models  # noqa: F401
from app.scans import models as scans_models  # noqa: F401
from app.targets import models as targets_models  # noqa: F401
