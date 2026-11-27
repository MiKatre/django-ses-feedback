from django.dispatch import Signal

# Sent inside the suppression transaction whenever a new EmailSuppression row is
# created (permanent bounce or complaint). Not re-sent on duplicate SNS
# deliveries for the same (sns_message_id, email).
#
# Kwargs:
#   email (str): stripped, lowercased recipient address
#   reason (str): EmailSuppression.Reason value ("bounce" or "complaint")
#   suppression (EmailSuppression): the created audit record
address_suppressed = Signal()
