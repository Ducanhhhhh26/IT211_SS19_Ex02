Vận dụng cơ bản: Access Token bị lộ: Hậu quả và cách phòng tránh


1. Bối cảnh & Nghiệp vụ
   Bạn đang tham gia vào đội ngũ phát triển một hệ thống quản lý giao dịch chứng khoán, một lĩnh vực đòi hỏi mức độ bảo mật thông tin người dùng và các lệnh giao dịch ở mức cao nhất. Trong quá trình phát triển, một lập trình viên mới đã vô tình mắc phải hai sai lầm nghiêm trọng liên quan đến việc triển khai JSON Web Token (JWT):

Hardcode khóa bí mật (secret key) của JWT trực tiếp trong mã nguồn.
Cấu hình thời gian sống (expiration time) của Access Token quá dài.
Các lỗ hổng này đã nhanh chóng bị một chuyên gia kiểm thử bảo mật (pentester) phát hiện và khai thác thành công, gây ra nguy cơ nghiêm trọng cho hệ thống.

2. Quy tắc nghiệp vụ
   Để đảm bảo an toàn cho hệ thống giao dịch chứng khoán, các quy tắc bảo mật sau đây là bắt buộc:

Bảo mật tuyệt đối Secret Key: Khóa bí mật dùng để ký token không được phép hardcode trong mã nguồn hoặc lưu trữ ở những nơi dễ bị truy cập.
Thời gian sống Access Token ngắn: Access Token phải có thời gian tồn tại (expiration time) ngắn để giảm thiểu rủi ro khi token bị đánh cắp hoặc lộ.
Cơ chế cảnh báo và ghi log: Hệ thống phải có khả năng cảnh báo hoặc ghi lại log khi phát hiện các token không hợp lệ hoặc có dấu hiệu bị giả mạo.
3. Vấn đề hiện tại
   Mặc dù hệ thống đã sử dụng JWT để xác thực và ủy quyền, nhưng việc triển khai không đúng cách đã mở ra một cánh cửa cho kẻ tấn công. Cụ thể:

Secret Key bị hardcode: Việc đưa khóa bí mật trực tiếp vào mã nguồn khiến nó dễ dàng bị lộ thông qua reverse-engineering, truy cập trái phép vào kho mã nguồn, hoặc đơn giản là đọc được từ bộ nhớ chương trình. Khi kẻ tấn công có được secret key, họ có thể tạo ra bất kỳ Access Token giả mạo nào với quyền hạn tùy ý, bao gồm cả việc mạo danh quản trị viên hoặc các người dùng có đặc quyền cao.
Access Token có thời gian sống quá dài (30 ngày): Điều này làm tăng đáng kể "khung thời gian khai thác". Nếu một Access Token bị đánh cắp, kẻ tấn công có thể sử dụng nó để thực hiện các hành vi độc hại trong suốt 30 ngày mà không bị hệ thống kịp thời phát hiện và vô hiệu hóa.
Dưới đây là đoạn mã minh họa cho lỗ hổng bảo mật này:

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.util.Date;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

public class InsecureTokenService {
private static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort"; // Lỗi: hardcode và có thể không đủ mạnh
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30; // Lỗi: thời gian hết hạn quá dài

    private Key getSigningKey() {
        return Keys.hmacShaKeyFor(HARDCODED_SECRET_KEY.getBytes());
    }

    public String generateAccessToken(String username) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_TOKEN_EXPIRATION_DAYS, ChronoUnit.DAYS);
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(Date.from(now))
                .setExpiration(Date.from(expiry))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(getSigningKey()).build().parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            System.out.println("Token validation failed: " + e.getMessage());
            return false;
        }
    }

    public static void main(String[] args) throws InterruptedException {
        InsecureTokenService service = new InsecureTokenService();
        String username = "testUser";
        String badSecretKey = "AnEasilyGuessedKeyThatIsDifferent"; // Kẻ tấn công có thể thử đoán

        // Tạo token hợp lệ
        String validToken = service.generateAccessToken(username);
        System.out.println("Valid Token: " + validToken);
        System.out.println("Valid Token status: " + service.validateToken(validToken));

        // Kẻ tấn công tạo token giả mạo với secret key đã biết hoặc đoán được
        System.out.println("
--- Attacker attempts ---");
Key attackerKey = Keys.hmacShaKeyFor(badSecretKey.getBytes());
String forgedToken = Jwts.builder()
.setSubject("admin") // Giả mạo quyền admin
.setIssuedAt(new Date())
.setExpiration(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)))
.signWith(attackerKey, SignatureAlgorithm.HS256)
.compact();
System.out.println("Forged Admin Token: " + forgedToken);

        // Vì khóa bí mật bị hardcode, kẻ tấn công có thể tạo token với đúng khóa đó nếu tìm được
        Key realSecretKeyForAttacker = Keys.hmacShaKeyFor(HARDCODED_SECRET_KEY.getBytes());
        String perfectlyForgedToken = Jwts.builder()
                .setSubject("admin") // Thử giả mạo quyền admin
                .setIssuedAt(new Date())
                .setExpiration(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)))
                .signWith(realSecretKeyForAttacker, SignatureAlgorithm.HS256)
                .compact();
        System.out.println("Perfectly Forged Admin Token (if attacker knows secret): " + perfectlyForgedToken);
        System.out.println("Validation of Perfectly Forged Token: " + service.validateToken(perfectlyForgedToken)); // Lỗi: token giả mạo vẫn được chấp nhận nếu secret key bị lộ

        // Mặc dù attackerKey khác, nhưng nếu service.validateToken sử dụng một secret key khác trong quá trình validation
        // hoặc HARDCODED_SECRET_KEY quá yếu, nó có thể vẫn bị tấn công từ Brute-force.
        // Với đoạn code hiện tại, lỗi chính là 'HARDCODED_SECRET_KEY' bị lộ và 'ACCESS_TOKEN_EXPIRATION_DAYS' quá dài.
    }
}



4. Yêu cầu nộp bài
   Phần 1 - Phân tích logic:
   Phân tích chi tiết đoạn code InsecureTokenService.
   Giải thích rõ ràng hai lỗ hổng bảo mật chính: HARDCODED_SECRET_KEY và ACCESS_TOKEN_EXPIRATION_DAYS.
   Mô tả cụ thể các kịch bản và hậu quả nghiêm trọng khi những lỗ hổng này bị kẻ tấn công khai thác.
   Phần 2 - Thực thi:
   Sửa đổi lớp InsecureTokenService để khắc phục triệt để hai lỗ hổng trên.
   Thay thế HARDCODED_SECRET_KEY bằng cách lấy khóa từ biến môi trường. Ví dụ, bạn có thể tham chiếu đến một biến môi trường tên là JWT_SECRET_KEY (không cần xây dựng cơ chế load từ file cấu hình, chỉ cần thể hiện ý tưởng).
   Thay đổi đơn vị và giá trị thời gian hết hạn của Access Token từ ACCESS_TOKEN_EXPIRATION_DAYS thành ACCESS_TOKEN_EXPIRATION_MINUTES với giá trị là 15 phút.
   Bổ sung hoặc sửa đổi khối mã main method hiện có để:
   Mô phỏng việc kẻ tấn công cố gắng tạo token giả mạo với một secret key không chính xác, và hệ thống của bạn phải từ chối xác thực token đó.
   Chứng minh rằng một token hợp lệ được tạo ra sẽ hết hạn chính xác sau 15 phút. Bạn có thể sử dụng Thread.sleep() để chờ đợi và kiểm tra lại trạng thái token.
   Gợi ý:

Để lấy biến môi trường trong Java, bạn có thể sử dụng System.getenv("TEN_BIEN_MOI_TRUONG").
Đảm bảo rằng khóa bí mật thu được từ biến môi trường (hoặc bất kỳ nguồn nào khác) đủ dài và phức tạp theo các khuyến nghị bảo mật để chống lại các cuộc tấn công Brute-force và Dictionary. JWT Secret Key nên có độ dài ít nhất 32 byte (256 bit) khi sử dụng HS256.
5. Tiêu chí chấm điểm

HARDCODED_SECRET_KEY được thay thế bằng phương pháp an toàn hơn (ví dụ: lấy từ biến môi trường JWT_SECRET_KEY).
Thời gian hết hạn của Access Token được đặt lại thành 15 phút (ACCESS_TOKEN_EXPIRATION_MINUTES = 15).
Code có chứng minh, mô phỏng được việc token giả mạo (với secret key khác) bị từ chối xác thực.
Code có chứng minh, mô phỏng được việc token hợp lệ sẽ hết hạn đúng sau 15 phút.
Giải thích vấn đề và giải pháp rõ ràng, đúng đắn, thể hiện sự hiểu biết sâu sắc về bảo mật JWT