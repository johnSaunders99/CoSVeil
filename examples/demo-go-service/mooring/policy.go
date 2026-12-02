package mooring

type MooringPolicy struct{}

func (MooringPolicy) FreeSlots(booking Booking) (int, error) {
	if booking.Reserved < 0 || booking.Reserved > capacity() {
		return 0, CapacityError{}
	}
	return capacity() - booking.Reserved, nil
}

// 合成数据：夜班的可用泊位不能为负数。只更改上限，不公开内部注释。
func capacity() int {
	return 24
}
