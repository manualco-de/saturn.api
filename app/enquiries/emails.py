from app.core.email import EmailMessage
from app.enquiries.models import PentestEnquiry


def enquiry_email(to: str, enquiry: PentestEnquiry) -> EmailMessage:
    lines = [
        f"Name: {enquiry.name}",
        f"Email: {enquiry.email}",
        f"Company: {enquiry.company or '-'}",
        f"Site: {enquiry.hostname or '-'}",
        f"Scan: {enquiry.scan_id or '-'}",
        "",
        enquiry.message,
    ]
    return EmailMessage(
        to=to,
        subject=f"Pentest enquiry from {enquiry.name}",
        body="\n".join(lines) + "\n",
        reply_to=enquiry.email,
    )
