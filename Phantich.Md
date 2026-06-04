# Phan tich SRS: Access Token bi lo

## 1. Phan tich logic code cu

Lop `InsecureTokenService` co 2 loi bao mat chinh:

- `HARDCODED_SECRET_KEY` duoc viet truc tiep trong source code.
- `ACCESS_TOKEN_EXPIRATION_DAYS = 30` lam token song qua lau.

### Loi 1: Secret key bi hardcode

Neu secret nam trong source code, nguoi co quyen xem repo, file build, jar, hoac binary co the khieu sao key nay de tao JWT gia.

Hau qua:

- Ke tan cong ky token voi quyen admin.
- Token gia co the duoc chap nhan boi he thong neu dung cung secret.
- Toan bo co che xac thuc/phan quyen dua tren JWT bi vo hieu.

### Loi 2: Token het han qua dai

Access token song 30 ngay tao ra khoang thoi gian tan cong rat lon. Neu token bi lo, ke tan cong co the dung no trong nhieu tuan ma khong can dang nhap lai.

Hau qua:

- Tang thoi gian bi khai thac sau khi token bi danh cap.
- Kho kho phat hien va vo hieu hoa kip thoi.
- Lam tang rui ro cho he thong giao dich co yeu cau bao mat cao.

## 2. Cach khac phuc da ap dung

- Lay secret tu bien moi truong `JWT_SECRET_KEY` thay vi hardcode.
- Kiem tra secret co do dai toi thieu 32 byte cho HS256.
- Rut ngan thoi gian song cua access token xuong 15 phut.
- Log canh bao khi token bi loi, het han, hoac sai chu ky.

## 3. Vi du code da sua

File da cap nhat:

- [src/main/java/springboot/ex02/InsecureTokenService.java](src/main/java/springboot/ex02/InsecureTokenService.java)
- [src/test/java/springboot/ex02/InsecureTokenServiceTests.java](src/test/java/springboot/ex02/InsecureTokenServiceTests.java)

## 4. Kiem chung

Bo test hien tai xac minh duoc:

- Token hop le voi secret dung se duoc chap nhan.
- Token ky bang secret khac se bi tu choi.
- Token cau hinh het han ngay lap tuc se bi tu choi.

## 5. Luu y khi chay demo

Can dat bien moi truong:

```powershell
$env:JWT_SECRET_KEY="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
```

Sau do co the chay class `InsecureTokenService` de xem mo phong tao token gia va token het han.
