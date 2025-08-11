package handlers

import (
	"crypto/tls"
	"database/sql"
	"net/http"
	"net/http/httputil"
	"net/url"
	"reverse-proxy-app/middleware"
	"reverse-proxy-app/models"
	"strconv"
	"strings"
	"time"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

type Handler struct {
	db *sql.DB
	cveProtection *middleware.CVEProtection
}

type Claims struct {
	Username string `json:"username"`
	jwt.StandardClaims
}

const jwtSecret = "your-super-secret-jwt-key-change-in-production"

func NewHandler(db *sql.DB, cveProtection *middleware.CVEProtection) *Handler {
	return &Handler{
		db: db,
		cveProtection: cveProtection,
	}
}

// SetCVEProtection 设置CVE防护实例
func (h *Handler) SetCVEProtection(cveProtection *middleware.CVEProtection) {
	h.cveProtection = cveProtection
}

// 添加DB访问方法
func (h *Handler) DB() *sql.DB {
	return h.db
}

// 登录处理
func (h *Handler) Login(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	var user models.User
	err := h.db.QueryRow("SELECT id, username, password FROM users WHERE username = ?", req.Username).
		Scan(&user.ID, &user.Username, &user.Password)

	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
		return
	}

	// 生成JWT token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		Username: user.Username,
		StandardClaims: jwt.StandardClaims{
			ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
		},
	})

	tokenString, err := token.SignedString([]byte(jwtSecret))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"token": tokenString, "user": user.Username})
}

// 注册处理
func (h *Handler) Register(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
		Email    string `json:"email"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	// 密码加密
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to hash password"})
		return
	}

	// 插入用户
	_, err = h.db.Exec("INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
		req.Username, string(hashedPassword), req.Email)

	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Username already exists"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"message": "User created successfully"})
}

// JWT认证中间件
func (h *Handler) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString := c.GetHeader("Authorization")
		if tokenString == "" || !strings.HasPrefix(tokenString, "Bearer ") {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Missing or invalid token"})
			c.Abort()
			return
		}

		tokenString = strings.TrimPrefix(tokenString, "Bearer ")

		claims := &Claims{}
		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
			return []byte(jwtSecret), nil
		})

		if err != nil || !token.Valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
			c.Abort()
			return
		}

		c.Set("username", claims.Username)
		c.Next()
	}
}

// 获取站点列表
func (h *Handler) GetSites(c *gin.Context) {
	rows, err := h.db.Query(`
		SELECT id, name, domain, target, status, use_ssl, cc_protection, cc_limit, cc_window_seconds, cc_block_duration, cve_protection, created_at, updated_at 
		FROM sites ORDER BY created_at DESC
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch sites"})
		return
	}
	defer rows.Close()

	var sites []models.Site
	for rows.Next() {
		var site models.Site
		err := rows.Scan(&site.ID, &site.Name, &site.Domain, &site.Target, &site.Status, &site.UseSSL,
			&site.CCProtection, &site.CCLimit, &site.CCWindowSeconds, &site.CCBlockDuration,
			&site.CVEProtection, &site.CreatedAt, &site.UpdatedAt)
		if err != nil {
			continue
		}
		sites = append(sites, site)
	}

	c.JSON(http.StatusOK, sites)
}

// 创建站点
func (h *Handler) CreateSite(c *gin.Context) {
	var site models.Site
	if err := c.ShouldBindJSON(&site); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	// 设置默认的CC防护参数
	if site.CCLimit <= 0 {
		site.CCLimit = 60
	}
	if site.CCWindowSeconds <= 0 {
		site.CCWindowSeconds = 60
	}
	if site.CCBlockDuration <= 0 {
		site.CCBlockDuration = 300
	}

	result, err := h.db.Exec(`
		INSERT INTO sites (name, domain, target, status, use_ssl, cc_protection, cc_limit, cc_window_seconds, cc_block_duration, cve_protection) 
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, site.Name, site.Domain, site.Target, site.Status, site.UseSSL, site.CCProtection, site.CCLimit, site.CCWindowSeconds, site.CCBlockDuration, site.CVEProtection)
	
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Domain already exists"})
		return
	}

	id, _ := result.LastInsertId()
	site.ID = int(id)
	site.CreatedAt = time.Now()
	site.UpdatedAt = time.Now()

	c.JSON(http.StatusCreated, site)
}

// 更新站点
func (h *Handler) UpdateSite(c *gin.Context) {
	id := c.Param("id")
	var site models.Site
	if err := c.ShouldBindJSON(&site); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	_, err := h.db.Exec(`
		UPDATE sites 
		SET name=?, domain=?, target=?, status=?, use_ssl=?, cc_protection=?, cc_limit=?, cc_window_seconds=?, cc_block_duration=?, cve_protection=? 
		WHERE id=?
	`, site.Name, site.Domain, site.Target, site.Status, site.UseSSL, site.CCProtection, site.CCLimit, site.CCWindowSeconds, site.CCBlockDuration, site.CVEProtection, id)
	
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update site"})
		return
	}

	// 立即刷新CVE防护配置缓存
	if h.cveProtection != nil {
		h.cveProtection.RefreshSiteConfigs()
	}

	c.JSON(http.StatusOK, gin.H{"message": "Site updated successfully"})
}

// 删除站点
func (h *Handler) DeleteSite(c *gin.Context) {
	id := c.Param("id")
	_, err := h.db.Exec("DELETE FROM sites WHERE id=?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete site"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Site deleted successfully"})
}

// 切换站点状态
func (h *Handler) ToggleSite(c *gin.Context) {
	id := c.Param("id")
	_, err := h.db.Exec("UPDATE sites SET status = NOT status WHERE id=?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to toggle site status"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Site status toggled successfully"})
}

// 获取代理状态
func (h *Handler) GetProxyStatus(c *gin.Context) {
	// 获取活跃站点数量
	var count int
	err := h.db.QueryRow("SELECT COUNT(*) FROM sites WHERE status = 1").Scan(&count)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get proxy status"})
		return
	}

	// 获取最近的站点
	rows, err := h.db.Query("SELECT name, domain, target FROM sites WHERE status = 1 ORDER BY updated_at DESC LIMIT 5")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get recent sites"})
		return
	}
	defer rows.Close()

	var recentSites []map[string]string
	for rows.Next() {
		var name, domain, target string
		if err := rows.Scan(&name, &domain, &target); err != nil {
			continue
		}
		recentSites = append(recentSites, map[string]string{
			"name":   name,
			"domain": domain,
			"target": target,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"active_sites": count,
		"recent_sites": recentSites,
		"proxy_status": "running",
	})
}

// 获取CC防护统计
func (h *Handler) GetCCStats(c *gin.Context) {
	stats := make(map[string]interface{})
	
	// 获取总拦截次数
	var totalBlocked int
	h.db.QueryRow("SELECT COUNT(*) FROM cc_records WHERE blocked = TRUE").Scan(&totalBlocked)
	stats["total_blocked"] = totalBlocked
	
	// 获取当前活跃封禁数
	var activeBlocked int
	h.db.QueryRow(`
		SELECT COUNT(*) FROM cc_records 
		WHERE blocked = TRUE AND blocked_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
	`).Scan(&activeBlocked)
	stats["active_blocked"] = activeBlocked
	
	// 获取最近24小时的攻击趋势
	rows, err := h.db.Query(`
		SELECT 
			DATE_FORMAT(blocked_at, '%H:00') as hour,
			COUNT(*) as count
		FROM cc_records 
		WHERE blocked_at > DATE_SUB(NOW(), INTERVAL 24 HOUR) 
		GROUP BY DATE_FORMAT(blocked_at, '%H:00')
		ORDER BY hour
	`)
	if err == nil {
		defer rows.Close()
		var trends []map[string]interface{}
		for rows.Next() {
			var hour string
			var count int
			if err := rows.Scan(&hour, &count); err == nil {
				trends = append(trends, map[string]interface{}{
					"hour":  hour,
					"count": count,
				})
			}
		}
		stats["attack_trends"] = trends
	}
	
	// 获取最近被封禁的IP
	rows, err = h.db.Query(`
		SELECT ip, domain, blocked_at 
		FROM cc_records 
		WHERE blocked = TRUE 
		ORDER BY blocked_at DESC 
		LIMIT 10
	`)
	if err == nil {
		defer rows.Close()
		var recentBlocked []map[string]interface{}
		for rows.Next() {
			var ip, domain string
			var blockedAt time.Time
			if err := rows.Scan(&ip, &domain, &blockedAt); err == nil {
				recentBlocked = append(recentBlocked, map[string]interface{}{
					"ip":         ip,
					"domain":     domain,
					"blocked_at": blockedAt,
				})
			}
		}
		stats["recent_blocked"] = recentBlocked
	}
	
	c.JSON(http.StatusOK, stats)
}

// 解封IP
func (h *Handler) UnblockIP(c *gin.Context) {
	var req struct {
		IP     string `json:"ip" binding:"required"`
		Domain string `json:"domain" binding:"required"`
	}
	
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}
	
	_, err := h.db.Exec(`
		UPDATE cc_records 
		SET blocked = FALSE 
		WHERE ip = ? AND domain = ? AND blocked = TRUE
	`, req.IP, req.Domain)
	
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to unblock IP"})
		return
	}
	
	c.JSON(http.StatusOK, gin.H{"message": "IP unblocked successfully"})
}

// 获取访问统计概览
func (h *Handler) GetAccessStats(c *gin.Context) {
	siteID := c.Query("site_id")
	days := c.DefaultQuery("days", "7") // 默认7天
	
	var stats models.AccessStats
	var whereClause string
	var args []interface{}
	
	if siteID != "" {
		whereClause = "WHERE site_id = ?"
		args = append(args, siteID)
	}
	
	// 总请求数
	query := "SELECT COUNT(*) FROM access_logs " + whereClause
	h.db.QueryRow(query, args...).Scan(&stats.TotalRequests)
	
	// 今日请求数
	todayQuery := "SELECT COUNT(*) FROM access_logs " + whereClause
	if whereClause != "" {
		todayQuery += " AND DATE(created_at) = CURDATE()"
		h.db.QueryRow(todayQuery, args...).Scan(&stats.TodayRequests)
	} else {
		todayQuery += " WHERE DATE(created_at) = CURDATE()"
		h.db.QueryRow(todayQuery).Scan(&stats.TodayRequests)
	}
	
	// 独立访客数
	uvQuery := "SELECT COUNT(DISTINCT client_ip) FROM access_logs " + whereClause
	if whereClause != "" {
		uvQuery += " AND created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	} else {
		uvQuery += " WHERE created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	}
	h.db.QueryRow(uvQuery, args...).Scan(&stats.UniqueVisitors)
	
	// 平均响应时间
	avgQuery := "SELECT AVG(response_time) FROM access_logs " + whereClause
	if whereClause != "" {
		avgQuery += " AND created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	} else {
		avgQuery += " WHERE created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	}
	h.db.QueryRow(avgQuery, args...).Scan(&stats.AvgResponseTime)
	
	// 成功率
	var successCount, totalCount int64
	successQuery := `
		SELECT 
			SUM(CASE WHEN status_code < 400 THEN 1 ELSE 0 END) as success,
			COUNT(*) as total 
		FROM access_logs ` + whereClause
	if whereClause != "" {
		successQuery += " AND created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	} else {
		successQuery += " WHERE created_at >= DATE_SUB(NOW(), INTERVAL " + days + " DAY)"
	}
	h.db.QueryRow(successQuery, args...).Scan(&successCount, &totalCount)
	if totalCount > 0 {
		stats.SuccessRate = float64(successCount) / float64(totalCount) * 100
	}
	
	// 获取地区统计
	stats.TopCountries = h.getTopCountries(siteID, days)
	
	// 获取路径统计
	stats.TopPaths = h.getTopPaths(siteID, days)
	
	// 获取小时统计
	stats.HourlyStats = h.getHourlyStats(siteID, days)
	
	// 获取每日统计
	stats.DailyStats = h.getDailyStats(siteID, days)
	
	// 获取状态码统计
	stats.StatusCodeStats = h.getStatusCodeStats(siteID, days)
	
	c.JSON(http.StatusOK, stats)
}

// 获取地区统计
func (h *Handler) getTopCountries(siteID, days string) []models.CountryStats {
	var query string
	var args []interface{}
	
	query = `
		SELECT country, COUNT(*) as count 
		FROM access_logs 
		WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
	`
	args = append(args, days)
	
	if siteID != "" {
		query += " AND site_id = ?"
		args = append(args, siteID)
	}
	
	query += " GROUP BY country ORDER BY count DESC LIMIT 10"
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		return []models.CountryStats{}
	}
	defer rows.Close()
	
	var countries []models.CountryStats
	var total int64
	
	for rows.Next() {
		var country models.CountryStats
		rows.Scan(&country.Country, &country.Count)
		countries = append(countries, country)
		total += country.Count
	}
	
	// 计算百分比
	for i := range countries {
		if total > 0 {
			countries[i].Percent = float64(countries[i].Count) / float64(total) * 100
		}
	}
	
	return countries
}

// 获取路径统计
func (h *Handler) getTopPaths(siteID, days string) []models.PathStats {
	var query string
	var args []interface{}
	
	query = `
		SELECT 
			path, 
			COUNT(*) as count, 
			AVG(response_time) as avg_time 
		FROM access_logs 
		WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
	`
	args = append(args, days)
	
	if siteID != "" {
		query += " AND site_id = ?"
		args = append(args, siteID)
	}
	
	query += " GROUP BY path ORDER BY count DESC LIMIT 20"
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		return []models.PathStats{}
	}
	defer rows.Close()
	
	var paths []models.PathStats
	for rows.Next() {
		var path models.PathStats
		rows.Scan(&path.Path, &path.Count, &path.AvgTime)
		paths = append(paths, path)
	}
	
	return paths
}

// 获取小时统计
func (h *Handler) getHourlyStats(siteID, days string) []models.HourlyStats {
	var query string
	var args []interface{}
	
	query = `
		SELECT 
			HOUR(created_at) as hour, 
			COUNT(*) as count 
		FROM access_logs 
		WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
	`
	args = append(args, days)
	
	if siteID != "" {
		query += " AND site_id = ?"
		args = append(args, siteID)
	}
	
	query += " GROUP BY HOUR(created_at) ORDER BY hour"
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		return []models.HourlyStats{}
	}
	defer rows.Close()
	
	// 初始化24小时数据
	hourlyStats := make([]models.HourlyStats, 24)
	for i := 0; i < 24; i++ {
		hourlyStats[i] = models.HourlyStats{Hour: i, Count: 0}
	}
	
	// 填充实际数据
	for rows.Next() {
		var hour int
		var count int64
		rows.Scan(&hour, &count)
		if hour >= 0 && hour < 24 {
			hourlyStats[hour].Count = count
		}
	}
	
	return hourlyStats
}

// 获取每日统计
func (h *Handler) getDailyStats(siteID, days string) []models.DailyStats {
	var query string
	var args []interface{}
	
	query = `
		SELECT 
			DATE(created_at) as date, 
			COUNT(*) as count 
		FROM access_logs 
		WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
	`
	args = append(args, days)
	
	if siteID != "" {
		query += " AND site_id = ?"
		args = append(args, siteID)
	}
	
	query += " GROUP BY DATE(created_at) ORDER BY date DESC"
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		return []models.DailyStats{}
	}
	defer rows.Close()
	
	var dailyStats []models.DailyStats
	for rows.Next() {
		var daily models.DailyStats
		rows.Scan(&daily.Date, &daily.Count)
		dailyStats = append(dailyStats, daily)
	}
	
	return dailyStats
}

// 获取状态码统计
func (h *Handler) getStatusCodeStats(siteID, days string) []models.StatusStats {
	var query string
	var args []interface{}
	
	query = `
		SELECT 
			status_code, 
			COUNT(*) as count 
		FROM access_logs 
		WHERE created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)
	`
	args = append(args, days)
	
	if siteID != "" {
		query += " AND site_id = ?"
		args = append(args, siteID)
	}
	
	query += " GROUP BY status_code ORDER BY count DESC"
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		return []models.StatusStats{}
	}
	defer rows.Close()
	
	var statusStats []models.StatusStats
	var total int64
	
	for rows.Next() {
		var status models.StatusStats
		rows.Scan(&status.StatusCode, &status.Count)
		statusStats = append(statusStats, status)
		total += status.Count
	}
	
	// 计算百分比
	for i := range statusStats {
		if total > 0 {
			statusStats[i].Percent = float64(statusStats[i].Count) / float64(total) * 100
		}
	}
	
	return statusStats
}

// 获取访问日志列表
func (h *Handler) GetAccessLogs(c *gin.Context) {
	page := c.DefaultQuery("page", "1")
	limit := c.DefaultQuery("limit", "50")
	siteID := c.Query("site_id")
	ip := c.Query("ip")
	method := c.Query("method")
	status := c.Query("status")
	
	// 构建查询条件
	conditions := []string{}
	args := []interface{}{}
	
	if siteID != "" {
		conditions = append(conditions, "site_id = ?")
		args = append(args, siteID)
	}
	
	if ip != "" {
		conditions = append(conditions, "client_ip LIKE ?")
		args = append(args, "%"+ip+"%")
	}
	
	if method != "" {
		conditions = append(conditions, "method = ?")
		args = append(args, method)
	}
	
	if status != "" {
		conditions = append(conditions, "status_code = ?")
		args = append(args, status)
	}
	
	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}
	
	// 计算总数
	countQuery := "SELECT COUNT(*) FROM access_logs " + whereClause
	var total int64
	h.db.QueryRow(countQuery, args...).Scan(&total)
	
	// 分页查询
	pageInt, _ := strconv.Atoi(page)
	limitInt, _ := strconv.Atoi(limit)
	offset := (pageInt - 1) * limitInt
	
	query := `
		SELECT id, site_id, site_name, domain, client_ip, user_agent, method, path, 
			   status_code, response_time, referer, country, city, created_at 
		FROM access_logs ` + whereClause + ` 
		ORDER BY created_at DESC 
		LIMIT ? OFFSET ?
	`
	args = append(args, limitInt, offset)
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch logs"})
		return
	}
	defer rows.Close()
	
	var logs []models.AccessLog
	for rows.Next() {
		var log models.AccessLog
		err := rows.Scan(&log.ID, &log.SiteID, &log.SiteName, &log.Domain, &log.ClientIP,
			&log.UserAgent, &log.Method, &log.Path, &log.StatusCode, &log.ResponseTime,
			&log.Referer, &log.Country, &log.City, &log.CreatedAt)
		if err != nil {
			continue
		}
		logs = append(logs, log)
	}
	
	c.JSON(http.StatusOK, gin.H{
		"logs":  logs,
		"total": total,
		"page":  pageInt,
		"limit": limitInt,
		"pages": (total + int64(limitInt) - 1) / int64(limitInt),
	})
}

// 导出访问日志
func (h *Handler) ExportAccessLogs(c *gin.Context) {
	siteID := c.Query("site_id")
	startDate := c.Query("start_date")
	endDate := c.Query("end_date")
	
	conditions := []string{}
	args := []interface{}{}
	
	if siteID != "" {
		conditions = append(conditions, "site_id = ?")
		args = append(args, siteID)
	}
	
	if startDate != "" {
		conditions = append(conditions, "DATE(created_at) >= ?")
		args = append(args, startDate)
	}
	
	if endDate != "" {
		conditions = append(conditions, "DATE(created_at) <= ?")
		args = append(args, endDate)
	}
	
	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}
	
	query := `
		SELECT site_name, domain, client_ip, method, path, status_code, 
			   response_time, country, city, created_at 
		FROM access_logs ` + whereClause + ` 
		ORDER BY created_at DESC
		LIMIT 10000
	`
	
	rows, err := h.db.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to export logs"})
		return
	}
	defer rows.Close()
	
	// 设置CSV响应头
	c.Header("Content-Type", "text/csv")
	c.Header("Content-Disposition", "attachment; filename=access_logs.csv")
	
	// 写入CSV头部
	c.String(http.StatusOK, "站点名称,域名,IP地址,请求方法,路径,状态码,响应时间(ms),国家,城市,访问时间\n")
	
	// 写入数据行
	for rows.Next() {
		var siteName, domain, clientIP, method, path, country, city string
		var statusCode int
		var responseTime int64
		var createdAt time.Time
		
		rows.Scan(&siteName, &domain, &clientIP, &method, &path, &statusCode, 
			&responseTime, &country, &city, &createdAt)
		
		c.String(http.StatusOK, "%s,%s,%s,%s,%s,%d,%d,%s,%s,%s\n",
			siteName, domain, clientIP, method, path, statusCode, responseTime,
			country, city, createdAt.Format("2006-01-02 15:04:05"))
	}
}

// 反向代理处理器
func (h *Handler) ProxyHandler(c *gin.Context) {
	host := c.Request.Host
	
	var site models.Site
	err := h.db.QueryRow("SELECT id, name, target, status, use_ssl FROM sites WHERE domain = ?", host).
		Scan(&site.ID, &site.Name, &site.Target, &site.Status, &site.UseSSL)

	if err != nil {
		if err == sql.ErrNoRows {
			c.HTML(http.StatusNotFound, "", `
<!DOCTYPE html>
<html>
<head>
    <title>站点未找到</title>
    <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 50px; background: #f5f5f5; }
        .container { max-width: 600px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .error-code { font-size: 72px; font-weight: bold; color: #e74c3c; margin-bottom: 20px; }
        .error-message { font-size: 24px; color: #2c3e50; margin-bottom: 20px; }
        .error-detail { color: #7f8c8d; margin-bottom: 30px; }
        .domain { background: #ecf0f1; padding: 5px 10px; border-radius: 5px; font-family: monospace; }
    </style>
</head>
<body>
    <div class="container">
        <div class="error-code">404</div>
        <div class="error-message">站点未找到</div>
        <div class="error-detail">
            域名 <span class="domain">`+host+`</span> 未配置反向代理
        </div>
        <p>请联系管理员添加此域名的代理配置</p>
    </div>
</body>
</html>`)
			return
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
			return
		}
	}

	// 检查站点是否启用
	if !site.Status {
		c.HTML(http.StatusServiceUnavailable, "", `
<!DOCTYPE html>
<html>
<head>
    <title>站点暂停服务</title>
    <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 50px; background: #f5f5f5; }
        .container { max-width: 600px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .error-code { font-size: 72px; font-weight: bold; color: #f39c12; margin-bottom: 20px; }
        .error-message { font-size: 24px; color: #2c3e50; margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="error-code">503</div>
        <div class="error-message">站点暂停服务</div>
        <p>站点 <strong>`+site.Name+`</strong> 暂时暂停服务</p>
        <p>请稍后再试或联系管理员</p>
    </div>
</body>
</html>`)
		return
	}

	// 解析目标URL
	targetURL, err := url.Parse(site.Target)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid target URL"})
		return
	}

	// 创建反向代理
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	
	// 配置自定义Transport以支持HTTPS目标服务器
	proxy.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // 跳过SSL证书验证
		},
	}
	
	// 自定义Director函数
	proxy.Director = func(req *http.Request) {
		req.URL.Scheme = targetURL.Scheme
		req.URL.Host = targetURL.Host
		req.Host = targetURL.Host
		
		// 添加原始主机头
		req.Header.Set("X-Original-Host", host)
		req.Header.Set("X-Forwarded-For", c.ClientIP())
		
		// 根据请求协议设置X-Forwarded-Proto
		proto := "http"
		if c.Request.TLS != nil || site.UseSSL {
			proto = "https"
		}
		req.Header.Set("X-Forwarded-Proto", proto)
	}

	// 错误处理
	proxy.ErrorHandler = func(rw http.ResponseWriter, r *http.Request, err error) {
		rw.WriteHeader(http.StatusBadGateway)
		rw.Write([]byte(`
<!DOCTYPE html>
<html>
<head>
    <title>代理错误</title>
    <style>
        body { font-family: Arial, sans-serif; text-align: center; padding: 50px; background: #f5f5f5; }
        .container { max-width: 600px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        .error-code { font-size: 72px; font-weight: bold; color: #e74c3c; margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="error-code">502</div>
        <h2>网关错误</h2>
        <p>无法连接到目标服务器</p>
        <p>请检查目标服务是否正常运行</p>
    </div>
</body>
</html>`))
	}

	// 执行代理
	proxy.ServeHTTP(c.Writer, c.Request)
}

// CVE攻击统计
func (h *Handler) GetCVEStats(c *gin.Context) {
	// 获取总攻击数
	var totalAttacks int64
	h.db.QueryRow("SELECT COUNT(*) FROM cve_attacks").Scan(&totalAttacks)

	// 获取今日攻击数
	var todayAttacks int64
	h.db.QueryRow(`
		SELECT COUNT(*) FROM cve_attacks 
		WHERE DATE(attack_time) = CURDATE()
	`).Scan(&todayAttacks)

	// 获取攻击类型统计
	rows, err := h.db.Query(`
		SELECT cve_type, COUNT(*) as count 
		FROM cve_attacks 
		GROUP BY cve_type 
		ORDER BY count DESC 
		LIMIT 10
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer rows.Close()

	var topAttackTypes []models.CVETypeStats
	for rows.Next() {
		var stat models.CVETypeStats
		rows.Scan(&stat.CVEType, &stat.Count)
		if totalAttacks > 0 {
			stat.Percent = float64(stat.Count) / float64(totalAttacks) * 100
		}
		topAttackTypes = append(topAttackTypes, stat)
	}

	// 获取攻击IP统计
	rows2, err := h.db.Query(`
		SELECT ip, COUNT(*) as count 
		FROM cve_attacks 
		GROUP BY ip 
		ORDER BY count DESC 
		LIMIT 10
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer rows2.Close()

	var topAttackIPs []models.CVEIPStats
	for rows2.Next() {
		var stat models.CVEIPStats
		rows2.Scan(&stat.IP, &stat.Count)
		if totalAttacks > 0 {
			stat.Percent = float64(stat.Count) / float64(totalAttacks) * 100
		}
		topAttackIPs = append(topAttackIPs, stat)
	}

	// 获取最近攻击记录
	rows3, err := h.db.Query(`
		SELECT id, ip, domain, cve_name, cve_type, request_method, 
		       request_path, risk_string, attack_time 
		FROM cve_attacks 
		ORDER BY attack_time DESC 
		LIMIT 20
	`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer rows3.Close()

	var recentAttacks []models.CVEAttack
	for rows3.Next() {
		var attack models.CVEAttack
		rows3.Scan(&attack.ID, &attack.IP, &attack.Domain, &attack.CVEName,
			&attack.CVEType, &attack.RequestMethod, &attack.RequestPath,
			&attack.RiskString, &attack.AttackTime)
		recentAttacks = append(recentAttacks, attack)
	}

	stats := models.CVEStats{
		TotalAttacks:   totalAttacks,
		TodayAttacks:   todayAttacks,
		TopAttackTypes: topAttackTypes,
		TopAttackIPs:   topAttackIPs,
		RecentAttacks:  recentAttacks,
	}

	c.JSON(http.StatusOK, stats)
}

// 获取CVE攻击日志
func (h *Handler) GetCVELogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset := (page - 1) * limit

	// 构建查询条件
	var whereClause strings.Builder
	var args []interface{}
	whereClause.WriteString("WHERE 1=1")

	if ip := c.Query("ip"); ip != "" {
		whereClause.WriteString(" AND ip LIKE ?")
		args = append(args, "%"+ip+"%")
	}

	if domain := c.Query("domain"); domain != "" {
		whereClause.WriteString(" AND domain LIKE ?")
		args = append(args, "%"+domain+"%")
	}

	if cveType := c.Query("cve_type"); cveType != "" {
		whereClause.WriteString(" AND cve_type = ?")
		args = append(args, cveType)
	}

	// 获取总数
	var total int64
	countQuery := "SELECT COUNT(*) FROM cve_attacks " + whereClause.String()
	h.db.QueryRow(countQuery, args...).Scan(&total)

	// 获取日志数据
	query := `
		SELECT id, ip, domain, cve_name, cve_type, request_method, 
		       request_path, request_headers, request_body, risk_string, attack_time 
		FROM cve_attacks ` + whereClause.String() + `
		ORDER BY attack_time DESC 
		LIMIT ? OFFSET ?
	`
	args = append(args, limit, offset)

	rows, err := h.db.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer rows.Close()

	var logs []models.CVEAttack
	for rows.Next() {
		var log models.CVEAttack
		rows.Scan(&log.ID, &log.IP, &log.Domain, &log.CVEName, &log.CVEType,
			&log.RequestMethod, &log.RequestPath, &log.RequestHeaders,
			&log.RequestBody, &log.RiskString, &log.AttackTime)
		logs = append(logs, log)
	}

	c.JSON(http.StatusOK, gin.H{
		"logs":  logs,
		"total": total,
		"page":  page,
		"limit": limit,
	})
}

// CVE规则管理相关API

// 获取CVE规则列表
func (h *Handler) GetCVERules(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	search := c.Query("search")
	cveType := c.Query("type")
	status := c.Query("status")

	offset := (page - 1) * limit

	// 构建查询条件
	var whereClause strings.Builder
	var args []interface{}

	whereClause.WriteString("WHERE 1=1")

	if search != "" {
		whereClause.WriteString(" AND (name LIKE ? OR cve_type LIKE ? OR risk_string LIKE ?)")
		searchPattern := "%" + search + "%"
		args = append(args, searchPattern, searchPattern, searchPattern)
	}

	if cveType != "" {
		whereClause.WriteString(" AND cve_type = ?")
		args = append(args, cveType)
	}

	if status != "" {
		whereClause.WriteString(" AND status = ?")
		args = append(args, status)
	}

	// 获取总数
	var total int64
	countQuery := "SELECT COUNT(*) FROM cve_rules " + whereClause.String()
	h.db.QueryRow(countQuery, args...).Scan(&total)

	// 获取规则数据
	query := `
		SELECT id, name, cve_type, request_type, location, risk_string, status, created_at, updated_at
		FROM cve_rules ` + whereClause.String() + `
		ORDER BY created_at DESC 
		LIMIT ? OFFSET ?
	`
	args = append(args, limit, offset)

	rows, err := h.db.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
		return
	}
	defer rows.Close()

	var rules []models.CVERule
	for rows.Next() {
		var rule models.CVERule
		rows.Scan(&rule.ID, &rule.Name, &rule.CVEType, &rule.RequestType,
			&rule.Location, &rule.RiskString, &rule.Status, &rule.CreatedAt, &rule.UpdatedAt)
		rules = append(rules, rule)
	}

	// 获取统计信息
	stats := h.getCVERulesStats()

	totalPages := (total + int64(limit) - 1) / int64(limit)

	c.JSON(http.StatusOK, gin.H{
		"rules":        rules,
		"total":        total,
		"page":         page,
		"limit":        limit,
		"total_pages":  totalPages,
		"current_page": page,
		"stats":        stats,
	})
}

// 获取CVE规则统计信息
func (h *Handler) getCVERulesStats() map[string]interface{} {
	stats := make(map[string]interface{})

	// 总规则数
	var total int64
	h.db.QueryRow("SELECT COUNT(*) FROM cve_rules").Scan(&total)
	stats["total"] = total

	// 启用规则数
	var active int64
	h.db.QueryRow("SELECT COUNT(*) FROM cve_rules WHERE status = 'active'").Scan(&active)
	stats["active"] = active

	// 禁用规则数
	var disabled int64
	h.db.QueryRow("SELECT COUNT(*) FROM cve_rules WHERE status = 'disabled'").Scan(&disabled)
	stats["disabled"] = disabled

	// 攻击类型数
	var types int64
	h.db.QueryRow("SELECT COUNT(DISTINCT cve_type) FROM cve_rules").Scan(&types)
	stats["types"] = types

	return stats
}

// 启用CVE规则
func (h *Handler) EnableCVERule(c *gin.Context) {
	ruleID := c.Param("id")

	_, err := h.db.Exec("UPDATE cve_rules SET status = 'active', updated_at = NOW() WHERE id = ?", ruleID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to enable CVE rule"})
		return
	}

	// 刷新CVE防护配置
	if h.cveProtection != nil {
		h.cveProtection.RefreshCVERules()
	}

	c.JSON(http.StatusOK, gin.H{"success": true, "message": "CVE规则已启用"})
}

// 禁用CVE规则
func (h *Handler) DisableCVERule(c *gin.Context) {
	ruleID := c.Param("id")

	_, err := h.db.Exec("UPDATE cve_rules SET status = 'disabled', updated_at = NOW() WHERE id = ?", ruleID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to disable CVE rule"})
		return
	}

	// 刷新CVE防护配置
	if h.cveProtection != nil {
		h.cveProtection.RefreshCVERules()
	}

	c.JSON(http.StatusOK, gin.H{"success": true, "message": "CVE规则已禁用"})
}

// 删除CVE规则
func (h *Handler) DeleteCVERule(c *gin.Context) {
	ruleID := c.Param("id")

	_, err := h.db.Exec("DELETE FROM cve_rules WHERE id = ?", ruleID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete CVE rule"})
		return
	}

	// 刷新CVE防护配置
	if h.cveProtection != nil {
		h.cveProtection.RefreshCVERules()
	}

	c.JSON(http.StatusOK, gin.H{"success": true, "message": "CVE规则已删除"})
}

// 添加CVE规则
func (h *Handler) AddCVERule(c *gin.Context) {
	// 解析请求体
	var rule struct {
		Name        string `json:"name" binding:"required"`
		CVEType     string `json:"cve_type" binding:"required"`
		RequestType string `json:"request_type"`
		Location    string `json:"location" binding:"required"`
		RiskString  string `json:"risk_string" binding:"required"`
		Status      string `json:"status"`
	}

	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request data: " + err.Error()})
		return
	}

	// 设置默认状态为active，如果未提供
	if rule.Status == "" {
		rule.Status = "active"
	}

	// 验证状态值
	if rule.Status != "active" && rule.Status != "disabled" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Status must be 'active' or 'disabled'"})
		return
	}

	// 验证location值
	validLocations := map[string]bool{
		"request_path": true,
		"request_body": true,
		"request_headers": true,
		"request_cookies": true,
	}

	if !validLocations[rule.Location] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid location value"})
		return
	}

	// 插入数据库
	result, err := h.db.Exec(
		"INSERT INTO cve_rules (name, cve_type, request_type, location, risk_string, status) VALUES (?, ?, ?, ?, ?, ?)",
		rule.Name, rule.CVEType, rule.RequestType, rule.Location, rule.RiskString, rule.Status,
	)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to add CVE rule: " + err.Error()})
		return
	}

	// 获取新插入的ID
	id, err := result.LastInsertId()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get new rule ID"})
		return
	}

	// 刷新CVE防护配置
	if h.cveProtection != nil {
		h.cveProtection.RefreshCVERules()
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "CVE规则已添加",
		"id":     id,
	})
}

// 更新站点CC防护状态
func (h *Handler) UpdateSiteCCProtection(c *gin.Context) {
	id := c.Param("id")
	var request struct {
		CCProtection     bool `json:"cc_protection"`
		CCLimit         int  `json:"cc_limit"`
		CCWindowSeconds int  `json:"cc_window_seconds"`
		CCBlockDuration int  `json:"cc_block_duration"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	_, err := h.db.Exec(`
		UPDATE sites 
		SET cc_protection=?, cc_limit=?, cc_window_seconds=?, cc_block_duration=? 
		WHERE id=?
	`, request.CCProtection, request.CCLimit, request.CCWindowSeconds, request.CCBlockDuration, id)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update CC protection"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "CC防护设置已更新"})
}

// 更新站点CVE防护状态
func (h *Handler) UpdateSiteCVEProtection(c *gin.Context) {
	id := c.Param("id")
	var request struct {
		CVEProtection bool `json:"cve_protection"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	_, err := h.db.Exec(`
		UPDATE sites 
		SET cve_protection=? 
		WHERE id=?
	`, request.CVEProtection, id)

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update CVE protection"})
		return
	}

	// 立即刷新CVE防护配置缓存
	if h.cveProtection != nil {
		h.cveProtection.RefreshSiteConfigs()
	}

	c.JSON(http.StatusOK, gin.H{"message": "CVE防护设置已更新"})
}
