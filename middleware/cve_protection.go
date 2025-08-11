package middleware

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
	rules       []CVERule              // CVE规则存储在内存中
	siteConfigs map[string]bool        // 每个站点的CVE防护状态
	mutex       sync.RWMutex           // 读写锁保护
	lastUpdate  time.Time
	errorPageHTML string
}

func NewCVEProtection(db *sql.DB) *CVEProtection {
	cve := &CVEProtection{
		db:          db,
		siteConfigs: make(map[string]bool),
	}
	cve.loadCVERules()
	cve.loadSiteConfigs()
	cve.loadErrorPage() // 加载错误页面
	cve.startConfigRefresh()
	return cve
}

// 加载错误页面HTML内容
func (cve *CVEProtection) loadErrorPage() {
	// 获取当前工作目录
	pwd, err := os.Getwd()
	if err != nil {
		log.Printf("Failed to get current directory: %v", err)
		return
	}
	
	// 构建501.html文件路径
	errorPagePath := filepath.Join(pwd, "static", "501.html")
	
	// 读取文件内容
	content, err := os.ReadFile(errorPagePath)
	if err != nil {
		log.Printf("Failed to read 501.html: %v", err)
		// 使用默认的错误页面
		cve.errorPageHTML = `<!DOCTYPE html>
<html><head><title>访问被拦截</title></head>
<body><h1>访问被拦截</h1><p>检测到恶意请求，访问已被拦截。</p></body></html>`
		return
	}
	
	cve.errorPageHTML = string(content)
	log.Println("✅ CVE防护错误页面加载成功")
}

// 加载CVE规则
// 从数据库加载CVE规则
func (cve *CVEProtection) loadCVERules() {
	cve.mutex.Lock()
	defer cve.mutex.Unlock()

	// 先尝试从数据库加载
	cve.loadCVERulesFromDB()
	
	// 如果数据库中没有规则，从JSON文件导入
	if len(cve.rules) == 0 {
		log.Println("数据库中没有CVE规则，尝试从JSON文件导入...")
		cve.loadCVERulesFromJSON()
	}
}

// 从JSON文件加载CVE规则（备用方法）
func (cve *CVEProtection) loadCVERulesFromJSON() {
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

	// 将JSON规则插入到数据库中
	for _, rule := range defense.Defend {
		_, err := cve.db.Exec(
			"INSERT IGNORE INTO cve_rules (name, cve_type, request_type, location, risk_string, status) VALUES (?, ?, ?, ?, ?, 'active')",
			rule.Name, rule.CVEType, rule.RequestType, rule.Location, rule.RiskString,
		)
		if err != nil {
			log.Printf("插入CVE规则失败: %v", err)
		}
	}

	// 重新从数据库加载规则
	cve.loadCVERulesFromDB()
	log.Printf("✅ 成功从JSON文件导入 %d 条CVE防护规则到数据库", len(defense.Defend))
}

// 从数据库加载CVE规则
func (cve *CVEProtection) loadCVERulesFromDB() {
	rows, err := cve.db.Query("SELECT name, cve_type, request_type, location, risk_string FROM cve_rules WHERE status = 'active'")
	if err != nil {
		log.Printf("Failed to load CVE rules from database: %v", err)
		return
	}
	defer rows.Close()

	var rules []CVERule
	for rows.Next() {
		var rule CVERule
		err := rows.Scan(&rule.Name, &rule.CVEType, &rule.RequestType, &rule.Location, &rule.RiskString)
		if err != nil {
			log.Printf("Failed to scan CVE rule: %v", err)
			continue
		}
		rules = append(rules, rule)
	}

	cve.rules = rules
	cve.lastUpdate = time.Now()
	log.Printf("✅ 从数据库加载了 %d 条CVE规则", len(rules))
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
        ticker := time.NewTicker(30 * time.Minute) // 改为30分钟
        defer ticker.Stop()

        for range ticker.C {
            cve.loadSiteConfigs()
        }
    }()
}

// 检查站点是否启用CVE防护（从内存缓存读取）
// 检查站点是否启用CVE防护（从内存缓存读取）
func (cve *CVEProtection) isCVEProtectionEnabled(domain string) bool {
    cve.mutex.RLock()
    defer cve.mutex.RUnlock()

    enabled, exists := cve.siteConfigs[domain]
    if !exists {
        return true  // 默认启用
    }
    return enabled  // 返回站点的CVE防护状态（true=1, false=0）
}

// CVE防护中间件
// CVE防护中间件
func (cve *CVEProtection) CVEProtectionMiddleware() gin.HandlerFunc {
    return func(c *gin.Context) {
        host := c.Request.Host
        clientIP := cve.getClientIP(c)  // 添加这一行来获取客户端IP
        
        // 检查站点是否启用CVE防护
        if !cve.isCVEProtectionEnabled(host) {
            // 站点未启用CVE防护，直接跳过检查
            c.Next()
            return
        }
        
        // 启用了CVE防护，进行攻击检测
        if rule := cve.detectCVEAttack(c); rule != nil {
            // 检测到攻击，拦截请求
            log.Printf("🛡️ CVE防护: 检测到 %s 攻击，IP: %s, 域名: %s", rule.Name, clientIP, host)
            
            // 记录攻击信息
            cve.recordCVEAttack(c, rule, clientIP, host)
            
            // 直接返回HTML内容，不使用模板渲染
            c.Header("Content-Type", "text/html; charset=utf-8")
            c.String(http.StatusForbidden, cve.errorPageHTML)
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
	log.Printf("🔍 CVE检测: 开始检测请求 %s %s", c.Request.Method, c.Request.URL.String())
	log.Printf("🔍 CVE检测: 加载了 %d 条规则", len(cve.rules))
	
	for i, rule := range cve.rules {
		log.Printf("🔍 CVE检测: 检查规则 %d - %s (类型: %s, 位置: %s, 风险字符串: %s)", i+1, rule.Name, rule.CVEType, rule.Location, rule.RiskString)
		
		// 检查请求方法是否匹配（如果规则指定了方法）
		if rule.RequestType != "" && rule.RequestType != c.Request.Method {
			log.Printf("🔍 CVE检测: 规则 %s 请求方法不匹配 (规则要求: %s, 实际: %s)", rule.Name, rule.RequestType, c.Request.Method)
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
			log.Printf("🔍 CVE检测: 检查路径 '%s' 是否包含 '%s'", fullURL, rule.RiskString)
			if strings.Contains(strings.ToLower(fullURL), strings.ToLower(rule.RiskString)) {
				log.Printf("🚨 CVE检测: 在路径中发现攻击! 规则: %s", rule.Name)
				return &rule
			}
		case "request_headers":
			for _, values := range c.Request.Header {
				for _, value := range values {
					if strings.Contains(strings.ToLower(value), strings.ToLower(rule.RiskString)) {
						log.Printf("🚨 CVE检测: 在请求头中发现攻击! 规则: %s", rule.Name)
						return &rule
					}
				}
			}
		case "request_body":
			// 检查POST请求体和GET查询参数
			if c.Request.Method == "GET" {
				// 对于GET请求，检查查询参数
				rawQuery := c.Request.URL.RawQuery
				log.Printf("🔍 CVE检测: 检查GET查询参数 '%s' 是否包含 '%s'", rawQuery, rule.RiskString)
				
				// 检查原始查询参数
				if strings.Contains(strings.ToLower(rawQuery), strings.ToLower(rule.RiskString)) {
					log.Printf("🚨 CVE检测: 在查询参数中发现攻击! 规则: %s", rule.Name)
					return &rule
				}
				
				// 检查URL解码后的查询参数
				if decodedQuery, err := url.QueryUnescape(rawQuery); err == nil {
					log.Printf("🔍 CVE检测: 检查解码后的查询参数 '%s' 是否包含 '%s'", decodedQuery, rule.RiskString)
					if strings.Contains(strings.ToLower(decodedQuery), strings.ToLower(rule.RiskString)) {
						log.Printf("🚨 CVE检测: 在解码后的查询参数中发现攻击! 规则: %s", rule.Name)
						return &rule
					}
				}
			} else if c.Request.Body != nil {
				// 对于POST等请求，检查请求体
				body, err := io.ReadAll(c.Request.Body)
				if err == nil && strings.Contains(strings.ToLower(string(body)), strings.ToLower(rule.RiskString)) {
					log.Printf("🚨 CVE检测: 在请求体中发现攻击! 规则: %s", rule.Name)
					// 重新设置body供后续使用
					c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
					return &rule
				}
				// 重新设置body供后续使用
				c.Request.Body = io.NopCloser(strings.NewReader(string(body)))
			}
		}
	}
	log.Printf("✅ CVE检测: 未发现攻击") 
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
			risk_string, attack_time
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, clientIP, domain, rule.Name, rule.CVEType, c.Request.Method,
		c.Request.URL.Path, headers, body, rule.RiskString, time.Now())
	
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

// 在文件末尾添加以下方法

// 手动刷新站点配置缓存
func (cve *CVEProtection) RefreshSiteConfigs() {
	cve.loadSiteConfigs()
	log.Println("✅ CVE防护配置已手动刷新")
}

// 手动刷新CVE规则
func (cve *CVEProtection) RefreshCVERules() {
	cve.loadCVERules()
	log.Println("✅ CVE规则已手动刷新")
}

// 添加配置变更通知
func (cve *CVEProtection) logConfigChange(domain string, oldState, newState bool) {
    log.Printf("🔄 CVE防护配置变更: 域名=%s, 旧状态=%v, 新状态=%v", domain, oldState, newState)
}

// 获取CVE防护实例的方法（用于外部调用）
func (cve *CVEProtection) GetInstance() *CVEProtection {
	return cve
}