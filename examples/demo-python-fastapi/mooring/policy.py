from fastapi import FastAPI

from .booking import Booking

app = FastAPI()


class MooringPolicy:
    def capacity(self) -> int:
        # 只在本機保留的班次說明。
        return 24


@app.post("/mooring/free")
def remaining(booking: Booking) -> int:
    return max(0, MooringPolicy().capacity() - booking.reserved)
