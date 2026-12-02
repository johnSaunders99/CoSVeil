#![allow(dead_code)]

use crate::common::{git_commit_all, init_git_repo, write_text};
use tempfile::TempDir;

/// Enterprise Java fixture (`acme-payroll-java`):
/// Spring Boot + MyBatis + SQL DDL + application.yml + pom.xml + Chinese comments +
/// L1 secrets (JDBC password, API key, webhook secret, internal domains, IP, employee emails) +
/// protected JDK/Spring/MyBatis/SLF4J/Lombok imports + untouched file + 2 baseline git commits.
pub fn build_java_enterprise_repo() -> TempDir {
    let dir = TempDir::new().expect("failed to create temp dir for java fixture");
    let root = dir.path();

    write_text(root, ".gitignore", "target/\n*.class\n*.log\n");

    write_text(
        root,
        "pom.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.acme.payroll</groupId>
    <artifactId>acme-payroll-service</artifactId>
    <version>1.4.0</version>

    <repositories>
        <repository>
            <id>acme-internal</id>
            <url>https://nexus.acme-corp.internal/repository/maven-releases/</url>
        </repository>
    </repositories>

    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.mybatis.spring.boot</groupId>
            <artifactId>mybatis-spring-boot-starter</artifactId>
        </dependency>
        <dependency>
            <groupId>org.postgresql</groupId>
            <artifactId>postgresql</artifactId>
        </dependency>
        <dependency>
            <groupId>org.projectlombok</groupId>
            <artifactId>lombok</artifactId>
        </dependency>
    </dependencies>
</project>
"#,
    );

    write_text(
        root,
        "src/main/java/com/acme/payroll/model/PayrollRecord.java",
        r#"package com.acme.payroll.model;

import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.LocalDate;

/**
 * 薪酬台账记录实体：存储子公司员工月度应发工资与代扣个税。
 */
@Table("t_payroll_record")
public class PayrollRecord {
    public static final String PAYROLL_STATUS_PENDING = "PENDING";
    public static final String PAYROLL_STATUS_DISBURSED = "DISBURSED";

    private Long payrollId;
    private String subsidiaryCode;
    private int payrollsCount;
    private BigDecimal grossSalary;
    private BigDecimal taxWithholding;
    private LocalDate payrollDate;

    public PayrollRecord() {}

    public PayrollRecord(Long payrollId, String subsidiaryCode, BigDecimal grossSalary, BigDecimal taxWithholding) {
        this.payrollId = payrollId;
        this.subsidiaryCode = subsidiaryCode;
        this.grossSalary = grossSalary;
        this.taxWithholding = taxWithholding;
    }

    public Long getPayrollId() {
        return payrollId;
    }

    public String getSubsidiaryCode() {
        return subsidiaryCode;
    }

    public int getPayrollsCount() {
        return payrollsCount;
    }

    public BigDecimal getGrossSalary() {
        return grossSalary;
    }

    public BigDecimal getTaxWithholding() {
        return taxWithholding;
    }

    public static class PayrollSummary {
        private final String subsidiaryCode;
        private final BigDecimal totalNet;

        public PayrollSummary(String subsidiaryCode, BigDecimal totalNet) {
            this.subsidiaryCode = subsidiaryCode;
            this.totalNet = totalNet;
        }

        public String getSubsidiaryCode() {
            return subsidiaryCode;
        }

        public BigDecimal getTotalNet() {
            return totalNet;
        }
    }
}
"#,
    );

    write_text(
        root,
        "src/main/java/com/acme/payroll/mapper/PayrollRecordMapper.java",
        r#"package com.acme.payroll.mapper;

import com.acme.payroll.model.PayrollRecord;
import java.util.List;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface PayrollRecordMapper {
    List<PayrollRecord> findPayrollsBySubsidiary(@Param("subsidiaryCode") String subsidiaryCode);

    int insertPayrollRecord(PayrollRecord record);
}
"#,
    );

    write_text(
        root,
        "src/main/resources/mapper/PayrollRecordMapper.xml",
        r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN"
        "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="com.acme.payroll.mapper.PayrollRecordMapper">
    <resultMap id="PayrollRecordMap" type="com.acme.payroll.model.PayrollRecord">
        <id column="payroll_id" property="payrollId"/>
        <result column="subsidiary_code" property="subsidiaryCode"/>
        <result column="gross_salary" property="grossSalary"/>
        <result column="tax_withholding" property="taxWithholding"/>
    </resultMap>

    <select id="findPayrollsBySubsidiary" resultMap="PayrollRecordMap">
        SELECT r.payroll_id, r.subsidiary_code, r.gross_salary, r.tax_withholding
        FROM t_payroll_record r
        INNER JOIN t_subsidiary_ledger s ON r.subsidiary_code = s.subsidiary_code
        WHERE r.subsidiary_code = #{subsidiaryCode}
          AND r.payroll_status = 'PENDING'
    </select>
</mapper>
"#,
    );

    write_text(
        root,
        "src/main/resources/db/migration/V1__init_payroll.sql",
        r#"CREATE TABLE t_payroll_record (
    payroll_id BIGINT PRIMARY KEY,
    subsidiary_code VARCHAR(32) NOT NULL,
    payroll_period VARCHAR(16) NOT NULL,
    gross_salary DECIMAL(18, 2) NOT NULL,
    tax_withholding DECIMAL(18, 2) NOT NULL,
    payroll_status VARCHAR(24) NOT NULL
);

CREATE INDEX idx_payroll_subsidiary ON t_payroll_record(subsidiary_code);
"#,
    );

    write_text(
        root,
        "src/main/resources/application.yml",
        r#"spring:
  application:
    name: acme-payroll-service
  datasource:
    url: jdbc:postgresql://10.24.8.15:5432/acme_payroll_prod?sslmode=require
    username: payroll_svc_rw
    password: Pr0d#AcMe!P@y9941

acme:
  payroll:
    erp-endpoint: https://erp-api.acme-corp.internal/v2/payroll
    ops-email: finops-oncall@acme-corp.com
    webhook-secret: whsec_7xK9mP2qR5vW8yZ1aB4cD6eF0gH3jL5n
    batch-size: 500
"#,
    );

    write_text(
        root,
        "src/main/java/com/acme/payroll/util/UntouchedAuditNotes.java",
        r#"package com.acme.payroll.util;

/**
 * 财务合规审计说明：本文件记录集团薪酬发放审批流程，严禁未经批准修改。
 */
public final class UntouchedAuditNotes {
    // 审计留痕常量：用于核对月度发薪批次
    public static final String COMPLIANCE_TAG = "ACME-PAYROLL-AUDIT-V1";

    private UntouchedAuditNotes() {}
}
"#,
    );

    init_git_repo(root, "Initial scaffold for acme-payroll-java");

    // Second baseline commit adding controller and service with intentional bug + Chinese comments.
    write_text(
        root,
        "src/main/java/com/acme/payroll/service/PayrollService.java",
        r#"package com.acme.payroll.service;

import com.acme.payroll.mapper.PayrollRecordMapper;
import com.acme.payroll.model.PayrollRecord;
import java.math.BigDecimal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class PayrollService {
    private static final Logger log = LoggerFactory.getLogger(PayrollService.class);
    private static final int PAYROLL_MAX_BATCH_SIZE = 500;
    private static final String ERP_SYNC_API_KEY = "sk_live_acme_9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";

    private final PayrollRecordMapper payrollRecordMapper;
    private final Map<String, BigDecimal> payrollCache = new HashMap<>();

    public PayrollService(PayrollRecordMapper payrollRecordMapper) {
        this.payrollRecordMapper = payrollRecordMapper;
    }

    public List<PayrollRecord> getPayrollsBySubsidiary(String subsidiaryCode) {
        return payrollRecordMapper.findPayrollsBySubsidiary(subsidiaryCode);
    }

    public BigDecimal computePayrollNet(BigDecimal grossSalary, BigDecimal taxWithholding) {
        if (grossSalary == null || taxWithholding == null) {
            throw new IllegalArgumentException("salary inputs must not be null");
        }
        return grossSalary.subtract(taxWithholding);
    }

    // 未修改方法中文注释：严禁跳过财务总账复核直接同步发薪数据
    public boolean isBatchWithinLimit(int count) {
        log.info("Checking batch size {} with key {}", count, ERP_SYNC_API_KEY.length());
        return count > 0 && count <= PAYROLL_MAX_BATCH_SIZE;
    }

    public int cacheSize() {
        return payrollCache.size();
    }
}
"#,
    );

    write_text(
        root,
        "src/main/java/com/acme/payroll/controller/PayrollController.java",
        r#"package com.acme.payroll.controller;

import com.acme.payroll.model.PayrollRecord;
import com.acme.payroll.service.PayrollService;
import java.math.BigDecimal;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 薪酬核算接口：根据子公司编号查询月度发薪明细，注意防重提。
 * Ref: https://jira.acme-corp.internal/browse/PAY-4821
 * @author zhang.wei@acme-corp.com
 */
@RestController
@RequestMapping("/api/v1/payroll")
public class PayrollController {
    private static final Logger log = LoggerFactory.getLogger(PayrollController.class);
    private final PayrollService payrollService;

    public PayrollController(PayrollService payrollService) {
        this.payrollService = payrollService;
    }

    /* 对接财务总账系统，严禁未审批直接打款 */
    @GetMapping("/subsidiaries/{subsidiaryId}/payrolls")
    public List<PayrollRecord> listSubsidiaryPayrolls(@PathVariable("subsidiaryId") String subsidiaryId) {
        log.debug("Listing payrolls for {}", subsidiaryId);
        return payrollService.getPayrollsBySubsidiary(subsidiaryId);
    }

    @GetMapping("/preview-net")
    public BigDecimal previewPayrollNet(
            @RequestParam("gross") BigDecimal gross,
            @RequestParam("tax") BigDecimal tax) {
        return payrollService.computePayrollNet(gross, tax);
    }
}
"#,
    );

    git_commit_all(root, "Add payroll service and controller endpoints");
    dir
}

/// Enterprise Go fixture (`acme-payroll-go`):
/// HTTP service + struct tags + embedded raw SQL + config.yaml + go.mod +
/// exported/unexported visibility invariants + protected stdlib/third-party imports +
/// hardcoded Bearer JWT, RFC1918 IP, internal domains, email, Chinese comments + 2 git commits.
pub fn build_go_enterprise_repo() -> TempDir {
    let dir = TempDir::new().expect("failed to create temp dir for go fixture");
    let root = dir.path();

    write_text(root, ".gitignore", "bin/\n*.exe\n*.log\n");

    write_text(
        root,
        "go.mod",
        r#"module git.acme-corp.internal/finops/payroll-gateway

go 1.22

require gopkg.in/yaml.v3 v3.0.1
"#,
    );

    write_text(
        root,
        "config/config.yaml",
        r#"payroll_service:
  listen_addr: "10.24.8.15:8443"
  upstream_url: "https://treasury.acme-corp.internal/api/payroll"
  database_dsn: "postgres://payroll_ro:S3cr3tP@ss2026@10.24.8.20:5432/payroll_db?sslmode=disable"
  notify_email: "payroll-alerts@acme-corp.com"
  max_payrolls_per_batch: 250
"#,
    );

    write_text(
        root,
        "internal/payroll/untouched_policy.go",
        r#"package payroll

// 发薪合规策略说明：本文件由风控团队维护，未经审批严禁修改。
const CompliancePolicyVersion = "2026-Q4"

// IsPolicyActive 返回当前风控策略是否生效
func IsPolicyActive() bool {
	return CompliancePolicyVersion != ""
}
"#,
    );

    init_git_repo(root, "Initial scaffold for acme-payroll-go");

    write_text(
        root,
        "internal/payroll/ledger.go",
        r#"package payroll

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultGatewayHost = "10.24.8.15:8443"
	internalAuthHeader = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwYXlyb2xsLXN2YyIsImlzcyI6ImFjbWUtY29ycCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	alertEmail         = "sre-payroll@acme-corp.com"
	MaxPayrollBatch    = 250
)

const selectPayrollSQL = `
	SELECT payroll_id, subsidiary_code, total_amount
	FROM t_payroll_record
	WHERE subsidiary_code = $1 AND payroll_status = 'ACTIVE'
`

type payrollEntry struct {
	payrollID string
	rawToken  string
	updatedAt time.Time
}

// PayrollLedger 管理各子公司薪酬台账与发薪批次状态
type PayrollLedger struct {
	PayrollID      string  `json:"payroll_id" db:"payroll_id"`
	SubsidiaryCode string  `json:"subsidiary_code" db:"subsidiary_code"`
	PayrollsCount  int     `json:"payrolls_count" db:"payrolls_count"`
	TotalAmount    float64 `json:"total_amount" db:"total_amount"`

	mu           sync.RWMutex
	payrollCache map[string]*payrollEntry
}

func NewPayrollLedger(id string, subsidiary string) *PayrollLedger {
	return &PayrollLedger{
		PayrollID:      id,
		SubsidiaryCode: normalizePayrollKey(subsidiary),
		payrollCache:   make(map[string]*payrollEntry),
	}
}

func normalizePayrollKey(code string) string {
	return strings.TrimSpace(strings.ToUpper(code))
}

func (l *PayrollLedger) CalculatePayroll(ctx context.Context, db *sql.DB) error {
	if ctx == nil {
		return errors.New("missing context")
	}
	if db != nil {
		_ = db.QueryRowContext(ctx, selectPayrollSQL, l.SubsidiaryCode)
	}
	return nil
}

// 校验发薪金额并写入子公司台账缓存
func (l *PayrollLedger) CachePayrollSnapshot(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.payrollCache == nil {
		l.payrollCache = make(map[string]*payrollEntry)
	}
	l.payrollCache[id] = &payrollEntry{
		payrollID: id,
		rawToken:  internalAuthHeader,
		updatedAt: time.Now(),
	}
}

func (l *PayrollLedger) HandlePayrollQuery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Gateway-Host", defaultGatewayHost)
	w.Header().Set("X-Alert-Owner", alertEmail)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := json.NewEncoder(w).Encode(l); err != nil {
		http.Error(w, fmt.Sprintf("encode error: %v", err), http.StatusInternalServerError)
	}
}
"#,
    );

    write_text(
        root,
        "cmd/payroll-server/main.go",
        r#"package main

import (
	"context"
	"log"
	"net/http"

	"git.acme-corp.internal/finops/payroll-gateway/internal/payroll"
)

func main() {
	ledger := payroll.NewPayrollLedger("PR-001", "SUB-CN")
	_ = ledger.CalculatePayroll(context.Background(), nil)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/payroll/query", ledger.HandlePayrollQuery)
	log.Println("starting server on 10.24.8.15:8443")
}
"#,
    );

    git_commit_all(root, "Add Go payroll ledger service and HTTP server");
    dir
}
