package demo.harbor;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

// 全部是虚构数据：只在内存里演示夜班泊位分配，不启动 Web 服务。
@SpringBootApplication
public class DispatchApplication {
    public static void main(String[] args) {
        SpringApplication.run(DispatchApplication.class, args);
    }

    @Bean
    CommandLineRunner report(MooringPolicy policy) {
        return args -> System.out.println("night: " + policy.freeSlots("night") + " free");
    }
}
