from typing import Literal
from pydantic import BaseModel, Field, field_validator

# Email addresses are validated without requiring the optional email-validator package.
class Login(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class StudentInput(BaseModel):
    matric: str = Field(min_length=4, max_length=50)
    first_name: str = Field(min_length=2, max_length=80)
    last_name: str = Field(min_length=2, max_length=80)
    email: str = Field(default="", max_length=254)
    department: str = Field(min_length=2, max_length=80)
    level: Literal['100', '200', '300', '400', '500', '600']
    status: Literal['active','inactive'] = 'active'

    @field_validator('matric','first_name','last_name','email','department')
    @classmethod
    def strip(cls, v: str):
        return v.strip()

    @field_validator('matric')
    @classmethod
    def valid_matric(cls, v):
        if not all(c.isalnum() or c in '/-_' for c in v):
            raise ValueError('Matric number may contain letters, numbers, /, - and _')
        return v.upper()

    @field_validator('email')
    @classmethod
    def valid_email(cls, v):
        if v and ('@' not in v or '.' not in v.split('@')[-1] or ' ' in v):
            raise ValueError('Enter a valid email address')
        return v.lower()


class ExamInput(BaseModel):
    code: str = Field(min_length=3,max_length=25)
    title: str = Field(min_length=3,max_length=120)
    department: str = Field(min_length=2,max_length=80)
    level: Literal['100','200','300','400','500','600','All']
    exam_date: str = Field(pattern=r'^\d{4}-\d{2}-\d{2}$')
    start_time: str = Field(pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    duration: int = Field(ge=15,le=600)
    venue: str = Field(min_length=2,max_length=120)
    status: Literal['scheduled','active','completed'] = 'scheduled'

    @field_validator('code','title','department','venue')
    @classmethod
    def strip(cls,v):
        return v.strip()

    @field_validator('exam_date')
    @classmethod
    def valid_date(cls,v):
        from datetime import date
        date.fromisoformat(v)
        return v


class VerificationInput(BaseModel):
    student_id: int = Field(gt=0)
    exam_id: int = Field(gt=0)
    outcome: Literal['match','no_match']


class UserInput(BaseModel):
    full_name: str = Field(min_length=3,max_length=100)
    email: str = Field(min_length=5,max_length=254)
    password: str = Field(min_length=12,max_length=200)
    role: Literal['admin','invigilator']

    @field_validator('email')
    @classmethod
    def valid_email(cls,v):
        v = v.strip().lower()
        if '@' not in v or '.' not in v.split('@')[-1] or ' ' in v:
            raise ValueError('Enter a valid email')
        return v


class ChangePassword(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12,max_length=200)


class UserAccessUpdate(BaseModel):
    role: Literal['admin','invigilator']
    active: bool
