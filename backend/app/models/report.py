from sqlalchemy import Column, Integer, String, Text
from app.core.database import Base

class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String, nullable=False)
    status = Column(String, default="Uploaded")
    vulnerabilities_count = Column(Integer, default=0)
    user_id = Column(Integer, index=True, nullable=True)
    classification_status = Column(String, nullable=True)
    validation_summary = Column(Text, nullable=True)