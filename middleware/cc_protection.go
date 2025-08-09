package middleware

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/http"
	"reverse-proxy-app/models"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type CCProtection struct {
	db *sql.DB
}

func NewCCProtection(db *sql.DB) *CCProtection {
	return &CCProtection{db: db}
}

// CC防护中间件
func (cc *CCProtection) CCProtectionMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		host := c.Request.Host
		clientIP := cc.getClientIP(c)
		
		// 获取站点CC配置
		var site models.Site
		err := cc.db.QueryRow(`
			SELECT id, name, cc_protection, cc_limit, cc_window_seconds, cc_block_duration 
			FROM sites WHERE domain = ? AND status = 1
		`, host).Scan(&site.ID, &site.Name, &site.CCProtection, &site.CCLimit, &site.CCWindowSeconds, &site.CCBlockDuration)

		if err != nil {
			// 站点不存在或未启用，继续处理
			c.Next()
			return
		}

		// 如果未启用CC防护，直接通过
		if !site.CCProtection {
			c.Next()
			return
		}

		// 检查IP是否被封禁
		if cc.isIPBlocked(clientIP, host, site.CCBlockDuration) {
			log.Printf("🛡️ CC防护: IP %s 访问 %s 被拦截 (仍在封禁期)", clientIP, host)
			cc.renderBlockedPage(c, site, clientIP)
			c.Abort()
			return
		}

		// 检查访问频率
		if cc.checkRateLimit(clientIP, host, site) {
			log.Printf("🛡️ CC防护: IP %s 访问 %s 超过限制，开始封禁", clientIP, host)
			cc.blockIP(clientIP, host)
			cc.renderBlockedPage(c, site, clientIP)
			c.Abort()
			return
		}

		// 记录本次访问
		cc.recordAccess(clientIP, host)
		
		log.Printf("✅ CC防护: IP %s 访问 %s 正常通过", clientIP, host)
		c.Next()
	}
}

// 获取真实客户端IP
func (cc *CCProtection) getClientIP(c *gin.Context) string {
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

// 检查IP是否被封禁
func (cc *CCProtection) isIPBlocked(ip, domain string, blockDuration int) bool {
	var blockedAt sql.NullTime
	err := cc.db.QueryRow(`
		SELECT blocked_at FROM cc_records 
		WHERE ip = ? AND domain = ? AND blocked = TRUE
		ORDER BY blocked_at DESC LIMIT 1
	`, ip, domain).Scan(&blockedAt)

	if err != nil || !blockedAt.Valid {
		return false
	}

	// 检查封禁是否过期
	unblockTime := blockedAt.Time.Add(time.Duration(blockDuration) * time.Second)
	if time.Now().After(unblockTime) {
		// 解除封禁
		cc.db.Exec(`
			UPDATE cc_records SET blocked = FALSE 
			WHERE ip = ? AND domain = ? AND blocked = TRUE
		`, ip, domain)
		return false
	}

	return true
}

// 检查访问频率限制
func (cc *CCProtection) checkRateLimit(ip, domain string, site models.Site) bool {
	windowStart := time.Now().Add(-time.Duration(site.CCWindowSeconds) * time.Second)
	
	var count int
	err := cc.db.QueryRow(`
		SELECT COUNT(*) FROM cc_records 
		WHERE ip = ? AND domain = ? AND last_time >= ? AND blocked = FALSE
	`, ip, domain, windowStart).Scan(&count)

	if err != nil {
		log.Printf("查询访问记录失败: %v", err)
		return false
	}

	return count >= site.CCLimit
}

// 记录访问
func (cc *CCProtection) recordAccess(ip, domain string) {
	// 使用 INSERT ... ON DUPLICATE KEY UPDATE 来更新或插入记录
	_, err := cc.db.Exec(`
		INSERT INTO cc_records (ip, domain, count, first_time, last_time) 
		VALUES (?, ?, 1, NOW(), NOW())
		ON DUPLICATE KEY UPDATE 
		count = count + 1, last_time = NOW()
	`, ip, domain)

	if err != nil {
		log.Printf("记录访问失败: %v", err)
	}
}

// 封禁IP
func (cc *CCProtection) blockIP(ip, domain string) {
	_, err := cc.db.Exec(`
		INSERT INTO cc_records (ip, domain, count, blocked, blocked_at) 
		VALUES (?, ?, 1, TRUE, NOW())
		ON DUPLICATE KEY UPDATE 
		blocked = TRUE, blocked_at = NOW()
	`, ip, domain)

	if err != nil {
		log.Printf("封禁IP失败: %v", err)
	}
}

// 渲染封禁页面
func (cc *CCProtection) renderBlockedPage(c *gin.Context, site models.Site, ip string) {
	blockTime := time.Duration(site.CCBlockDuration) * time.Second
	
	html := fmt.Sprintf(`
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>访问被限制 - CC防护</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #333;
        }
        .container {
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(20px);
            border-radius: 20px;
            padding: 40px;
            max-width: 500px;
            text-align: center;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.3);
        }
        .shield {
            width: 80px;
            height: 80px;
            background: linear-gradient(135deg, #e74c3c, #c0392b);
            border-radius: 50%%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 20px;
            font-size: 32px;
            color: white;
        }
        h1 { color: #e74c3c; margin-bottom: 20px; font-size: 28px; }
        .warning { color: #e67e22; margin-bottom: 20px; font-size: 18px; font-weight: 600; }
        .info { background: #ecf0f1; padding: 15px; border-radius: 10px; margin: 20px 0; }
        .info-item { margin: 8px 0; display: flex; justify-content: space-between; }
        .countdown { 
            font-size: 24px; 
            font-weight: bold; 
            color: #e74c3c; 
            margin: 20px 0; 
        }
        .tips {
            background: #d5f4e6;
            border: 2px solid #27ae60;
            border-radius: 10px;
            padding: 20px;
            margin-top: 20px;
        }
        .tips h3 { color: #27ae60; margin-bottom: 10px; }
        .tips ul { text-align: left; color: #2c3e50; }
        .tips li { margin: 5px 0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="shield">
            🛡️
        </div>
        
        <h1>访问频率限制</h1>
        <div class="warning">您的访问过于频繁，已被暂时限制</div>
        
        <div class="info">
            <div class="info-item">
                <span><strong>站点名称:</strong></span>
                <span>%s</span>
            </div>
            <div class="info-item">
                <span><strong>您的IP:</strong></span>
                <span>%s</span>
            </div>
            <div class="info-item">
                <span><strong>限制频率:</strong></span>
                <span>%d次/%d秒</span>
            </div>
            <div class="info-item">
                <span><strong>封禁时长:</strong></span>
                <span>%s</span>
            </div>
        </div>
        
        <div class="countdown" id="countdown">
            请等待 %d 秒后重试
        </div>
        
        <div class="tips">
            <h3>💡 如何避免被限制？</h3>
            <ul>
                <li>降低访问频率，避免过于频繁的请求</li>
                <li>如果是正常使用，请等待封禁时间过期</li>
                <li>如有疑问，请联系网站管理员</li>
                <li>确保您的网络环境安全，避免恶意软件发送请求</li>
            </ul>
        </div>
    </div>
    
    <script>
        let seconds = %d;
        const countdownElement = document.getElementById('countdown');
        
        const timer = setInterval(() => {
            seconds--;
            if (seconds <= 0) {
                countdownElement.innerHTML = '可以重试了，<a href="javascript:location.reload()">点击刷新</a>';
                clearInterval(timer);
            } else {
                countdownElement.innerHTML = '请等待 ' + seconds + ' 秒后重试';
            }
        }, 1000);
        
        // 自动刷新
        setTimeout(() => {
            location.reload();
        }, %d * 1000);
    </script>
</body>
</html>`, site.Name, ip, site.CCLimit, site.CCWindowSeconds, blockTime, site.CCBlockDuration, site.CCBlockDuration, site.CCBlockDuration)

	c.Header("Content-Type", "text/html; charset=utf-8")
	c.String(http.StatusTooManyRequests, html)
}

// 清理过期记录（定期调用）
func (cc *CCProtection) CleanupExpiredRecords() {
	// 删除1天前的记录
	_, err := cc.db.Exec(`
		DELETE FROM cc_records 
		WHERE last_time < DATE_SUB(NOW(), INTERVAL 1 DAY) AND blocked = FALSE
	`)
	if err != nil {
		log.Printf("清理过期记录失败: %v", err)
	}
}
