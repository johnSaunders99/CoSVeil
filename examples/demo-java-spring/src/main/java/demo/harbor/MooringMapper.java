package demo.harbor;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface MooringMapper {
    int reservedUnits(@Param("shift") String shift);
}
