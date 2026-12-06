from pydantic import BaseModel


class Booking(BaseModel):
    reserved: int
