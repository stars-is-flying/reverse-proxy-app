package middleware

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// CVE规则结构
type CVERule struct {
	Name        string `json:"name"`
	CVEType     string `json:"cve_type"`
	RequestType string `json:"request_type"`
	Location    string `json:"location"`
	RiskString  string `json:"risk_string"`
}

type CVEDefense struct {
	Defend []CVERule `json:"defend"`
}

// 站点配置缓存
type SiteConfig struct {
	Domain        string
	CVEProtection bool
}

// CVE防护结构体
type CVEProtection struct {
	db          *sql.DB
	rules       []CVERule
	siteConfigs map[string]bool // 域名 -> 是否启用CVE防护
	mutex       sync.RWMutex    // 读写锁保护缓存
	lastUpdate  time.Time       // 最后更新时间
}

// 创建CVE防护实例
func NewCVEProtection(db *sql.DB) *CVEProtection {
	cve := &CVEProtection{
		db:          db,
		siteConfigs: make(map[string]bool),
	}
	cve.loadCVERules()
	cve.loadSiteConfigs()
	cve.startConfigRefresh()
	return cve
}

// 加载CVE规则
func (cve *CVEProtection) loadCVERules() {
	file, err := os.Open("CVE-DEFEN.json")
	if err != nil {
		log.Printf("⚠️ 无法加载CVE防护规则文件: %v", err)
		return
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		log.Printf("⚠️ 读取CVE防护规则文件失败: %v", err)
		return
	}

	var defense CVEDefense
	if err := json.Unmarshal(data, &defense); err != nil {
		log.Printf("⚠️ 解析CVE防护规则失败: %v", err)
		return
	}

	cve.rules = defense.Defend
	log.Printf("✅ 成功加载 %d 条CVE防护规则", len(cve.rules))
}

// 加载站点配置到内存缓存
func (cve *CVEProtection) loadSiteConfigs() {
	cve.mutex.Lock()
	defer cve.mutex.Unlock()

	rows, err := cve.db.Query("SELECT domain, cve_protection FROM sites")
	if err != nil {
		log.Printf("查询站点配置失败: %v", err)
		return
	}
	defer rows.Close()

	// 清空现有缓存
	cve.siteConfigs = make(map[string]bool)

	for rows.Next() {
		var domain string
		var cveProtection bool
		if err := rows.Scan(&domain, &cveProtection); err != nil {
			log.Printf("扫描站点配置失败: %v", err)
			continue
		}
		cve.siteConfigs[domain] = cveProtection
	}

	cve.lastUpdate = time.Now()
	log.Printf("已加载 %d 个站点的CVE防护配置到内存缓存", len(cve.siteConfigs))
}

// 启动配置刷新定时器
func (cve *CVEProtection) startConfigRefresh() {
	go func() {
		ticker := time.NewTicker(5 * time.Minute) // 每5分钟刷新一次
		defer ticker.Stop()

		for range ticker.C {
			cve.loadSiteConfigs()
		}
	}()
}

// 检查站点是否启用CVE防护（从内存缓存读取）
func (cve *CVEProtection) isCVEProtectionEnabled(domain string) bool {
	cve.mutex.RLock()
	defer cve.mutex.RUnlock()

	enabled, exists := cve.siteConfigs[domain]
	if !exists {
		// 如果缓存中没有，默认启用防护
		return true
	}
	return enabled
}

// CVE防护中间件
func (cve *CVEProtection) CVEProtectionMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		host := c.Request.Host
		clientIP := cve.getClientIP(c)
		
		// 从内存缓存检查是否启用CVE防护
		if !cve.isCVEProtectionEnabled(host) {
			// 站点未启用CVE防护，继续处理
			c.Next()
			return
		}
		
		// 检测CVE攻击
		if rule := cve.detectCVEAttack(c); rule != nil {
			log.Printf("🛡️ CVE防护: 检测到 %s 攻击，IP: %s, 域名: %s", rule.Name, clientIP, host)
			
			// 记录攻击信息
			cve.recordCVEAttack(c, rule, clientIP, host)
			
			// 返回403禁止访问
			c.JSON(http.StatusForbidden, gin.H{
				"error":   "CVE Attack Detected",
				"message": fmt.Sprintf("检测到%s攻击，请求已被拦截", rule.Name),
				"cve":     rule.Name,
			})
			c.Abort()
			return
		}
		
		c.Next()
	}
}

// 获取客户端IP
func (cve *CVEProtection) getClientIP(c *gin.Context) string {
	// 优先从 X-Forwarded-For 获取
	xForwardedFor := c.GetHeader("X-Forwarded-For")
	if xForwardedFor != "" {
		ips := strings.Split(xForwardedFor, ",")
		if len(ips) > 0 {
			return strings.TrimSpace(ips[0])
		}
	}
	
	// 从 X-Real-IP 获取
	xRealIP := c.GetHeader("X-Real-IP")
	if xRealIP != "" {
		return xRealIP
	}
	
	// 最后从 RemoteAddr 获取
	return c.ClientIP()
}

// 检测CVE攻击
func (cve *CVEProtection) detectCVEAttack(c *gin.Context) *CVERule {
	for _, rule := range cve.rules {
		// 检查请求方法是否匹配（如果规则指定了方法）
		if rule.RequestType != "" && rule.RequestType != c.Request.Method {
			continue
		}
		
		// 根据位置检查风险字符串
		switch rule.Location {
		case "request_path":
			// 检查URL路径和查询参数
			fullURL := c.Request.URL.Path
			if c.Request.URL.RawQuery != "" {
				fullURL += "?" + c.Request.URL.RawQuery
			}
			if strings.Contains(strings.ToLower(fullURL), strings.ToLower(rule.RiskString)) {
				return &rule
			}
		case "request_headers":
			for _, values := range c.Request.Header {
				for _, value := range values {
					if strings.Contains(strings.ToLower(value), strings.ToLower(rule.RiskString)) {
						return &rule
					}
				}
			}
		case "request_body":
			// 检查POST请求体和GET查询参数
			if c.Request.Method == "GET" {
				// 对于GET请求，检查查询参数
				if strings.Contains(strings.ToLower(c.Request.URL.RawQuery), strings.ToLower(rule.RiskString)) {
					return &rule
				}
			} else if c.Request.Body != nil {
				// 对于POST等请求，检查请求体
				body, err := io.ReadAll(c.Request.Body)
				if err == nil && strings.Contains(strings.ToLower(string(body)), strings.ToLower(rule.RiskString)) {
					// 重新设置body供后续使用
					c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
					return &rule
				}
				// 重新设置body供后续使用
				c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
			}
		}
	}
	return nil
}

// 记录CVE攻击
func (cve *CVEProtection) recordCVEAttack(c *gin.Context, rule *CVERule, clientIP, domain string) {
	// 获取请求体
	body := ""
	if c.Request.Body != nil {
		bodyBytes, err := io.ReadAll(c.Request.Body)
		if err == nil {
			body = string(bodyBytes)
			// 重新设置body
			c.Request.Body = io.NopCloser(strings.NewReader(body))
		}
	}
	
	// 获取请求头
	headers := ""
	for key, values := range c.Request.Header {
		headers += fmt.Sprintf("%s: %s\n", key, strings.Join(values, ", "))
	}
	
	// 插入攻击记录
	_, err := cve.db.Exec(`
		INSERT INTO cve_attacks (
			ip, domain, cve_name, cve_type, request_method, 
			request_path, request_headers, request_body, 
			risk_string, location, attack_time
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, clientIP, domain, rule.Name, rule.CVEType, c.Request.Method,
		c.Request.URL.Path, headers, body, rule.RiskString, rule.Location, time.Now())
	
	if err != nil {
		log.Printf("记录CVE攻击失败: %v", err)
	}
}

// 清理过期记录
func (cve *CVEProtection) CleanupExpiredRecords() {
	// 删除30天前的记录
	expiredTime := time.Now().AddDate(0, 0, -30)
	_, err := cve.db.Exec(`
		DELETE FROM cve_attacks WHERE attack_time < ?
	`, expiredTime)
	
	if err != nil {
		log.Printf("清理CVE攻击记录失败: %v", err)
	} else {
		log.Printf("✅ CVE攻击记录清理完成")
	}
}