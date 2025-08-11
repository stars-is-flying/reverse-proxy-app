package models

import (
	"database/sql"
	"time"
	"fmt"
)

type User struct {
	ID       int       `json:"id"`
	Username string    `json:"username"`
	Password string    `json:"password"`
	Email    string    `json:"email"`
	CreateAt time.Time `json:"create_at"`
}

type Site struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	Target      string    `json:"target"`
	Status      bool      `json:"status"`
	UseSSL      bool      `json:"use_ssl"`           // 是否使用SSL/HTTPS
	// CC防护配置
	CCProtection     bool  `json:"cc_protection"`      // 是否启用CC防护
	CCLimit          int   `json:"cc_limit"`           // 每分钟允许请求数
	CCWindowSeconds  int   `json:"cc_window_seconds"`  // 统计窗口时间(秒)
	CCBlockDuration  int   `json:"cc_block_duration"`  // 封禁时长(秒)
	// CVE防护配置
	CVEProtection    bool  `json:"cve_protection"`     // 是否启用CVE防护
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"` 
}

// CC防护访问记录
type CCRecord struct {
	IP        string    `json:"ip"`
	Domain    string    `json:"domain"`
	Count     int       `json:"count"`
	FirstTime time.Time `json:"first_time"`
	LastTime  time.Time `json:"last_time"`
	Blocked   bool      `json:"blocked"`
	BlockedAt *time.Time `json:"blocked_at"`
}

// 访问日志记录
type AccessLog struct {
	ID         int       `json:"id"`
	SiteID     int       `json:"site_id"`
	SiteName   string    `json:"site_name"`
	Domain     string    `json:"domain"`
	ClientIP   string    `json:"client_ip"`
	UserAgent  string    `json:"user_agent"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	StatusCode int       `json:"status_code"`
	ResponseTime int64   `json:"response_time"` // 毫秒
	Referer    string    `json:"referer"`
	Country    string    `json:"country"`
	City       string    `json:"city"`
	CreatedAt  time.Time `json:"created_at"`
}

// 访问统计
type AccessStats struct {
	TotalRequests    int64   `json:"total_requests"`
	TodayRequests    int64   `json:"today_requests"`
	UniqueVisitors   int64   `json:"unique_visitors"`
	AvgResponseTime  float64 `json:"avg_response_time"`
	SuccessRate      float64 `json:"success_rate"`
	TopCountries     []CountryStats `json:"top_countries"`
	TopPaths         []PathStats    `json:"top_paths"`
	HourlyStats      []HourlyStats  `json:"hourly_stats"`
	DailyStats       []DailyStats   `json:"daily_stats"`
	StatusCodeStats  []StatusStats  `json:"status_code_stats"`
}

type CountryStats struct {
	Country string `json:"country"`
	Count   int64  `json:"count"`
	Percent float64 `json:"percent"`
}

type PathStats struct {
	Path    string `json:"path"`
	Count   int64  `json:"count"`
	AvgTime float64 `json:"avg_time"`
}

type HourlyStats struct {
	Hour  int   `json:"hour"`
	Count int64 `json:"count"`
}

type DailyStats struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}

type StatusStats struct {
	StatusCode int   `json:"status_code"`
	Count      int64 `json:"count"`
	Percent    float64 `json:"percent"`
}

// CVE攻击记录
type CVEAttack struct {
	ID            int       `json:"id"`
	IP            string    `json:"ip"`
	Domain        string    `json:"domain"`
	CVEName       string    `json:"cve_name"`
	CVEType       string    `json:"cve_type"`
	RequestMethod string    `json:"request_method"`
	RequestPath   string    `json:"request_path"`
	RequestHeaders string   `json:"request_headers"`
	RequestBody   string    `json:"request_body"`
	RiskString    string    `json:"risk_string"`
	AttackTime    time.Time `json:"attack_time"`
}

// CVE攻击统计
type CVEStats struct {
	TotalAttacks   int64           `json:"total_attacks"`
	TodayAttacks   int64           `json:"today_attacks"`
	TopAttackTypes []CVETypeStats  `json:"top_attack_types"`
	TopAttackIPs   []CVEIPStats    `json:"top_attack_ips"`
	RecentAttacks  []CVEAttack     `json:"recent_attacks"`
}

type CVETypeStats struct {
	CVEType string `json:"cve_type"`
	Count   int64  `json:"count"`
	Percent float64 `json:"percent"`
}

type CVEIPStats struct {
	IP      string `json:"ip"`
	Count   int64  `json:"count"`
	Percent float64 `json:"percent"`
}

// CVE规则模型
type CVERule struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	CVEType     string    `json:"cve_type"`
	RequestType string    `json:"request_type"`
	Location    string    `json:"location"`
	RiskString  string    `json:"risk_string"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func InitDB(db *sql.DB) error {
	// 创建用户表
	userTable := `
	CREATE TABLE IF NOT EXISTS users (
		id INT AUTO_INCREMENT PRIMARY KEY,
		username VARCHAR(50) UNIQUE NOT NULL,
		password VARCHAR(255) NOT NULL,
		email VARCHAR(100),
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`

	// 创建站点表（添加CC防护字段、SSL支持和CVE防护）
	siteTable := `
	CREATE TABLE IF NOT EXISTS sites (
		id INT AUTO_INCREMENT PRIMARY KEY,
		name VARCHAR(100) NOT NULL,
		domain VARCHAR(255) UNIQUE NOT NULL,
		target VARCHAR(255) NOT NULL,
		status BOOLEAN DEFAULT TRUE,
		use_ssl BOOLEAN DEFAULT FALSE,
		cc_protection BOOLEAN DEFAULT FALSE,
		cc_limit INT DEFAULT 60,
		cc_window_seconds INT DEFAULT 60,
		cc_block_duration INT DEFAULT 300,
		cve_protection BOOLEAN DEFAULT FALSE,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
	)`

	// 创建CC防护记录表
	ccTable := `
	CREATE TABLE IF NOT EXISTS cc_records (
		id INT AUTO_INCREMENT PRIMARY KEY,
		ip VARCHAR(45) NOT NULL,
		domain VARCHAR(255) NOT NULL,
		count INT DEFAULT 1,
		first_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		last_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
		blocked BOOLEAN DEFAULT FALSE,
		blocked_at TIMESTAMP NULL,
		INDEX idx_ip_domain (ip, domain),
		INDEX idx_blocked_at (blocked_at),
		INDEX idx_last_time (last_time)
	)`

	// 创建访问日志表
	accessLogTable := `
	CREATE TABLE IF NOT EXISTS access_logs (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		site_id INT NOT NULL,
		site_name VARCHAR(100) NOT NULL,
		domain VARCHAR(255) NOT NULL,
		client_ip VARCHAR(45) NOT NULL,
		user_agent TEXT,
		method VARCHAR(10) NOT NULL,
		path TEXT NOT NULL,
		status_code INT NOT NULL,
		response_time BIGINT DEFAULT 0,
		referer TEXT,
		country VARCHAR(100) DEFAULT '',
		city VARCHAR(100) DEFAULT '',
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		INDEX idx_site_id (site_id),
		INDEX idx_client_ip (client_ip),
		INDEX idx_created_at (created_at),
		INDEX idx_domain (domain),
		INDEX idx_status_code (status_code),
		INDEX idx_site_created (site_id, created_at)
	)`

	// 创建每日统计汇总表（用于优化查询性能）
	dailyStatsTable := `
	CREATE TABLE IF NOT EXISTS daily_stats (
		id INT AUTO_INCREMENT PRIMARY KEY,
		site_id INT NOT NULL,
		domain VARCHAR(255) NOT NULL,
		date DATE NOT NULL,
		total_requests BIGINT DEFAULT 0,
		unique_visitors BIGINT DEFAULT 0,
		avg_response_time DECIMAL(10,2) DEFAULT 0,
		success_requests BIGINT DEFAULT 0,
		error_requests BIGINT DEFAULT 0,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
		UNIQUE KEY unique_site_date (site_id, date),
		INDEX idx_date (date),
		INDEX idx_site_id (site_id)
	)`

	// 创建CVE攻击记录表
	cveAttacksTable := `
	CREATE TABLE IF NOT EXISTS cve_attacks (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		ip VARCHAR(45) NOT NULL,
		domain VARCHAR(255) NOT NULL,
		cve_name VARCHAR(100) NOT NULL,
		cve_type VARCHAR(50) NOT NULL,
		request_method VARCHAR(10) NOT NULL,
		request_path TEXT NOT NULL,
		request_headers TEXT,
		request_body TEXT,
		risk_string VARCHAR(500) NOT NULL,
		attack_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		INDEX idx_ip (ip),
		INDEX idx_domain (domain),
		INDEX idx_cve_type (cve_type),
		INDEX idx_attack_time (attack_time),
		INDEX idx_ip_domain (ip, domain)
	)`

	// 创建CVE规则表
	cveRulesTable := `
	CREATE TABLE IF NOT EXISTS cve_rules (
		id INT AUTO_INCREMENT PRIMARY KEY,
		name VARCHAR(255) NOT NULL,
		cve_type VARCHAR(100) NOT NULL,
		request_type VARCHAR(20),
		location VARCHAR(50) NOT NULL,
		risk_string TEXT NOT NULL,
		status ENUM('active', 'disabled') DEFAULT 'active',
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
		INDEX idx_cve_type (cve_type),
		INDEX idx_status (status)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`

	if _, err := db.Exec(cveRulesTable); err != nil {
		return fmt.Errorf("failed to create cve_rules table: %v", err)
	}
	
	tables := []string{userTable, siteTable, ccTable, accessLogTable, dailyStatsTable, cveAttacksTable}
	
	for _, table := range tables {
		if _, err := db.Exec(table); err != nil {
			return err
		}
	}

	return nil
}