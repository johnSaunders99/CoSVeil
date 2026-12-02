package demo.harbor;

import org.springframework.stereotype.Service;

@Service
public class MooringPolicy {
    private final MooringMapper mapper;

    public MooringPolicy(MooringMapper mapper) {
        this.mapper = mapper;
    }

    public int freeSlots(String shift) {
        return Math.max(0, capacity() - mapper.reservedUnits(shift));
    }

    // 合成场景：夜班上限独立于预约记录，调整它不应改动已经预留的泊位。
    private int capacity() {
        return 24;
    }
}
