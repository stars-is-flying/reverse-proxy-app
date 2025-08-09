package middleware

import (
	"database/sql"
	"log"
	"net"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type AccessLogger struct {
	db *sql.DB
}

func NewAccessLogger(db *sql.DB) *AccessLogger {
	return &AccessLogger{db: db}
}

// 访问日志中间件
func (al *AccessLogger) AccessLogMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		
		// 处理请求
		c.Next()
		
		// 记录访问日志
		go al.logAccess(c, start)
	}
}

// 记录访问日志
func (al *AccessLogger) logAccess(c *gin.Context, start time.Time) {
	host := c.Request.Host
	
	// 获取站点信息
	var siteID int
	var siteName string
	err := al.db.QueryRow("SELECT id, name FROM sites WHERE domain = ?", host).
		Scan(&siteID, &siteName)
	
	if err != nil {
		// 站点不存在，跳过记录
		return
	}
	
	// 计算响应时间
	responseTime := time.Since(start).Milliseconds()
	
	// 获取客户端信息
	clientIP := al.getClientIP(c)
	userAgent := c.Request.UserAgent()
	method := c.Request.Method
	path := c.Request.URL.Path
	if c.Request.URL.RawQuery != "" {
		path += "?" + c.Request.URL.RawQuery
	}
	statusCode := c.Writer.Status()
	referer := c.Request.Referer()
	
	// 获取地理位置信息（简化版，实际项目中可以使用GeoIP服务）
	country, city := al.getLocationInfo(clientIP)
	
	// 插入访问日志
	_, err = al.db.Exec(`
		INSERT INTO access_logs 
		(site_id, site_name, domain, client_ip, user_agent, method, path, status_code, response_time, referer, country, city) 
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, siteID, siteName, host, clientIP, userAgent, method, path, statusCode, responseTime, referer, country, city)
	
	if err != nil {
		log.Printf("记录访问日志失败: %v", err)
	}
}

// 获取客户端IP
func (al *AccessLogger) getClientIP(c *gin.Context) string {
	// 优先从 X-Forwarded-For 获取
	xForwardedFor := c.GetHeader("X-Forwarded-For")
	if xForwardedFor != "" {
		ips := strings.Split(xForwardedFor, ",")
		if len(ips) > 0 {
			ip := strings.TrimSpace(ips[0])
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}

	// 从 X-Real-IP 获取
	xRealIP := c.GetHeader("X-Real-IP")
	if xRealIP != "" && net.ParseIP(xRealIP) != nil {
		return xRealIP
	}

	// 最后从 RemoteAddr 获取
	ip, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	if err != nil {
		return c.Request.RemoteAddr
	}
	return ip
}

// 获取地理位置信息（简化版）
func (al *AccessLogger) getLocationInfo(ip string) (country, city string) {
	// 简化版地理位置识别
	if strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") {
		return "本地", "本地"
	}
	
	// 这里可以集成真实的GeoIP服务，如MaxMind GeoLite2
	// 现在返回默认值
	return "未知", "未知"
}

// 定期汇总统计数据
func (al *AccessLogger) DailyStatsAggregation() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	
	for range ticker.C {
		al.aggregateDailyStats()
	}
}

// 汇总每日统计
func (al *AccessLogger) aggregateDailyStats() {
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	
	// 汇总昨天的数据
	_, err := al.db.Exec(`
		INSERT INTO daily_stats (site_id, domain, date, total_requests, unique_visitors, avg_response_time, success_requests, error_requests)
		SELECT 
			site_id,
			domain,
			DATE(created_at) as date,
			COUNT(*) as total_requests,
			COUNT(DISTINCT client_ip) as unique_visitors,
			AVG(response_time) as avg_response_time,
			SUM(CASE WHEN status_code < 400 THEN 1 ELSE 0 END) as success_requests,
			SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as error_requests
		FROM access_logs 
		WHERE DATE(created_at) = ?
		GROUP BY site_id, domain, DATE(created_at)
		ON DUPLICATE KEY UPDATE
			total_requests = VALUES(total_requests),
			unique_visitors = VALUES(unique_visitors),
			avg_response_time = VALUES(avg_response_time),
			success_requests = VALUES(success_requests),
			error_requests = VALUES(error_requests),
			updated_at = NOW()
	`, yesterday)
	
	if err != nil {
		log.Printf("汇总每日统计失败: %v", err)
	}
}

// 清理旧的访问日志
func (al *AccessLogger) CleanupOldLogs() {
	// 删除30天前的访问日志
	_, err := al.db.Exec(`
		DELETE FROM access_logs 
		WHERE created_at < DATE_SUB(NOW(), INTERVAL 30 DAY)
	`)
	if err != nil {
		log.Printf("清理旧访问日志失败: %v", err)
	}
}
