from app.core.config import get_settings
from app.core.rate_limit import limit_by_ip

limit_enquiries = limit_by_ip(
    "enquiry-ip",
    limit=lambda: get_settings().enquiry_ip_limit,
    window_seconds=lambda: get_settings().enquiry_window_seconds,
)
