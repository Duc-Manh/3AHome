-- Script khởi tạo cơ sở dữ liệu 3ahome trên VPS Windows (103.68.85.209)
-- Mở tab Query trong MySQL Workbench, dán nội dung này và nhấn Execute (biểu tượng tia sét)

CREATE DATABASE IF NOT EXISTS `3ahome` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `3ahome`;

-- 1. Bảng simu: Lưu đăng ký thông tin người dùng phòng mô phỏng 3D từ Web 3ahome.vn & Mobile
CREATE TABLE IF NOT EXISTS `simu` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `full_name` VARCHAR(255) NOT NULL,
  `email` VARCHAR(255) NOT NULL,
  `phone` VARCHAR(50) NOT NULL,
  `count` INT DEFAULT 1,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Bảng login: Quản lý tài khoản đăng nhập hệ thống phân quyền (authen 1: Admin, 2: Employee)
CREATE TABLE IF NOT EXISTS `login` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `full_name` VARCHAR(255) NOT NULL,
  `room` VARCHAR(100) DEFAULT NULL,
  `position` VARCHAR(100) DEFAULT NULL,
  `gmail` VARCHAR(255) NOT NULL UNIQUE,
  `password` VARCHAR(255) NOT NULL,
  `phone` VARCHAR(50) DEFAULT NULL,
  `authen` INT NOT NULL DEFAULT 2,
  `state` VARCHAR(50) DEFAULT 'active',
  `last_online` DATETIME DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Bảng devices: Quản lý thiết bị Smart Home (Đèn, điều hòa, quạt, rèm cửa...)
CREATE TABLE IF NOT EXISTS `devices` (
  `id` VARCHAR(100) PRIMARY KEY,
  `name` VARCHAR(255) NOT NULL,
  `cluster_id` VARCHAR(50) DEFAULT 'living_room',
  `room_id` VARCHAR(50) DEFAULT 'living',
  `type` VARCHAR(50) NOT NULL,
  `is_online` TINYINT(1) DEFAULT 1,
  `is_on` TINYINT(1) DEFAULT 0,
  `brightness` INT DEFAULT 100,
  `color_value` BIGINT DEFAULT 4294967295,
  `current_temp` FLOAT DEFAULT 25.0,
  `target_temp` FLOAT DEFAULT 24.0,
  `ac_mode` VARCHAR(50) DEFAULT 'cool',
  `fan_speed` VARCHAR(50) DEFAULT 'auto',
  `humidity` FLOAT DEFAULT 60.0,
  `power_watts` FLOAT DEFAULT 0.0,
  `mqtt_topic` VARCHAR(255) DEFAULT NULL,
  `last_updated` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Bảng activity_logs: Ghi lịch sử hoạt động thiết bị và thao tác điều khiển
CREATE TABLE IF NOT EXISTS `activity_logs` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `source` VARCHAR(100) DEFAULT 'system',
  `device_name` VARCHAR(100) DEFAULT NULL,
  `message` TEXT NOT NULL,
  `level` VARCHAR(20) DEFAULT 'info',
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Dữ liệu thiết bị mẫu ban đầu (để Web và Mobile có dữ liệu hiển thị ngay)
INSERT INTO `devices` (`id`, `name`, `cluster_id`, `room_id`, `type`, `is_online`, `is_on`, `brightness`, `color_value`, `current_temp`, `target_temp`, `ac_mode`, `fan_speed`, `humidity`, `power_watts`)
VALUES
('dev_light_01', 'Đèn trần chính', 'living_room', 'living', 'light', 1, 1, 85, 4120814347, 26.5, 24.0, 'cool', 'auto', 58.0, 35.0),
('dev_ac_01', 'Điều hòa Daikin', 'living_room', 'living', 'ac', 1, 1, 100, 4294967295, 25.0, 23.0, 'cool', 'medium', 55.0, 850.0),
('dev_curtain_01', 'Rèm cửa tự động', 'living_room', 'living', 'curtain', 1, 0, 0, 4294967295, 26.0, 24.0, 'auto', 'auto', 58.0, 15.0),
('dev_light_bed_01', 'Đèn ngủ ấm', 'bedroom', 'bed', 'light', 1, 0, 30, 4120814347, 27.0, 25.0, 'cool', 'auto', 62.0, 12.0),
('dev_fan_01', 'Quạt trần phòng khách', 'living_room', 'living', 'fan', 1, 1, 100, 4294967295, 26.0, 24.0, 'cool', 'high', 58.0, 65.0)
ON DUPLICATE KEY UPDATE `name` = VALUES(`name`);

-- 5. Bảng site_visits: Thu thập và thống kê lượng truy cập thực tế của người dùng
CREATE TABLE IF NOT EXISTS `site_visits` (
  `id` BIGINT AUTO_INCREMENT PRIMARY KEY,
  `session_id` VARCHAR(100) NOT NULL,
  `ip_address` VARCHAR(100) DEFAULT NULL,
  `user_agent` TEXT DEFAULT NULL,
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `last_active` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_session (`session_id`),
  INDEX idx_created (`created_at`),
  INDEX idx_active (`last_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Bảng consult: Lưu thông tin khách hàng đăng ký nhận tư vấn miễn phí
CREATE TABLE IF NOT EXISTS `consult` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `full_name` VARCHAR(255) NOT NULL,
  `email` VARCHAR(255) NOT NULL,
  `phone` VARCHAR(50) NOT NULL,
  `type` VARCHAR(100) NOT NULL,
  `content` TEXT DEFAULT NULL,
  `status` INT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Bảng news: Quản lý bài đăng tin tức, dự án, sự kiện doanh nghiệp
CREATE TABLE IF NOT EXISTS `news` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `topic` VARCHAR(100) NOT NULL,
  `title` VARCHAR(255) NOT NULL,
  `content` TEXT NOT NULL,
  `image` VARCHAR(255) DEFAULT NULL,
  `author` VARCHAR(255) NOT NULL,
  `status` INT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Bảng project: Quản lý hồ sơ dự án triển khai thông minh 3AHOME
CREATE TABLE IF NOT EXISTS `project` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `type` VARCHAR(255) NOT NULL,
  `title` VARCHAR(500) NOT NULL,
  `content` TEXT NOT NULL,
  `place` VARCHAR(255) NOT NULL,
  `year` VARCHAR(50) DEFAULT NULL,
  `start` VARCHAR(50) DEFAULT NULL,
  `image` VARCHAR(500) DEFAULT NULL,
  `status` INT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Bảng device: Quản lý danh mục vật tư & sản phẩm thiết bị 3AHOME
CREATE TABLE IF NOT EXISTS `device` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `brand` VARCHAR(255) NOT NULL,
  `name` VARCHAR(255) NOT NULL,
  `image` VARCHAR(500) DEFAULT NULL,
  `status` INT NOT NULL DEFAULT 1
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Bảng user_activity_logs: Giám sát lịch sử đăng nhập & thời điểm truy cập danh mục
CREATE TABLE IF NOT EXISTS `user_activity_logs` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `login_id` INT NOT NULL,
  `action_type` VARCHAR(50) NOT NULL,
  `module` VARCHAR(50) NOT NULL,
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX `idx_login_act` (`login_id`, `action_type`, `module`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Bảng locations: Quản lý dự án khách hàng & địa điểm lắp đặt
CREATE TABLE IF NOT EXISTS `locations` (
  `location_id` INT AUTO_INCREMENT PRIMARY KEY,
  `location_name` VARCHAR(255) NOT NULL DEFAULT 'Dự án mới chưa đặt tên',
  `address` VARCHAR(255) DEFAULT 'Chưa cập nhật địa chỉ',
  `customer_name` VARCHAR(255) DEFAULT NULL,
  `customer_phone` VARCHAR(50) DEFAULT NULL,
  `customer_email` VARCHAR(255) DEFAULT NULL,
  `customer_pass` VARCHAR(255) DEFAULT '3AH@me',
  `status` VARCHAR(50) DEFAULT 'installing',
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. Bảng gateways: Quản lý IoT Gateway (3ONEDATA / RCU)
CREATE TABLE IF NOT EXISTS `gateways` (
  `gateway_id` INT AUTO_INCREMENT PRIMARY KEY,
  `location_id` INT DEFAULT NULL,
  `gateway_sn` VARCHAR(100) NOT NULL UNIQUE,
  `ip_address` VARCHAR(50) DEFAULT '192.168.1.250',
  `status` VARCHAR(50) DEFAULT 'offline',
  `last_seen` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT `fk_gateways_location` FOREIGN KEY (`location_id`) REFERENCES `locations` (`location_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 13. Bảng devices: Danh mục thiết bị thuộc Gateway
CREATE TABLE IF NOT EXISTS `devices` (
  `device_id` INT AUTO_INCREMENT PRIMARY KEY,
  `gateway_id` INT NOT NULL,
  `device_code` VARCHAR(100) NOT NULL UNIQUE,
  `device_name` VARCHAR(255) NOT NULL,
  `floor` VARCHAR(100) DEFAULT 'Khu vực chính',
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT `fk_devices_gateway` FOREIGN KEY (`gateway_id`) REFERENCES `gateways` (`gateway_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 14. Bảng telemetry_data: Lưu dữ liệu viễn trắc của thiết bị IoT
CREATE TABLE IF NOT EXISTS `telemetry_data` (
  `id` BIGINT AUTO_INCREMENT PRIMARY KEY,
  `device_id` INT NOT NULL,
  `show` TEXT DEFAULT NULL,
  `meter` TEXT DEFAULT NULL,
  `control` TEXT DEFAULT NULL,
  `setup` TEXT DEFAULT NULL,
  `timer` TEXT DEFAULT NULL,
  `device_groups` TEXT DEFAULT NULL,
  `units` TEXT DEFAULT NULL,
  `feedback` TEXT DEFAULT NULL,
  `alarm` TEXT DEFAULT NULL,
  `icon` TEXT DEFAULT NULL,
  `recorded_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX `idx_telemetry_dev_time` (`device_id`, `recorded_at`),
  INDEX `idx_telemetry_time` (`recorded_at`),
  CONSTRAINT `fk_telemetry_device` FOREIGN KEY (`device_id`) REFERENCES `devices` (`device_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 15. Bảng storage: Quản lý vật tư kho (thiết bị, số lượng xuất, tồn kho, thời gian vào/ra)
CREATE TABLE IF NOT EXISTS `storage` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `device_code` VARCHAR(100) NOT NULL,
  `name` VARCHAR(255) NOT NULL,
  `quantity` INT NOT NULL DEFAULT 1,
  `quantity_out` INT DEFAULT 0,
  `quantity_remain` INT DEFAULT 0,
  `time` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `time_in` DATETIME NULL,
  `time_out` DATETIME NULL,
  `status` VARCHAR(50) DEFAULT '1'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 16. Bảng licenses: Quản lý cấp phát & phê duyệt Offline License (ký số Ed25519) cho các dự án local (AAA_Bia5h, BMS...)
CREATE TABLE IF NOT EXISTS `licenses` (
  `id` INT AUTO_INCREMENT PRIMARY KEY,
  `license_code` VARCHAR(80) NOT NULL UNIQUE,
  `project_code` VARCHAR(80) NOT NULL,
  `project_name` VARCHAR(255) NOT NULL,
  `customer_name` VARCHAR(255) DEFAULT '',
  `customer_phone` VARCHAR(50) DEFAULT '',
  `machine_id` VARCHAR(120) NOT NULL,
  `plan_type` VARCHAR(30) NOT NULL DEFAULT 'term',
  `duration_days` INT DEFAULT NULL,
  `issued_at` DATETIME DEFAULT NULL,
  `expires_at` DATETIME DEFAULT NULL,
  `features_json` TEXT DEFAULT NULL,
  `license_key` TEXT DEFAULT NULL,
  `status` VARCHAR(30) NOT NULL DEFAULT 'pending',
  `requested_by` VARCHAR(255) DEFAULT '',
  `requested_by_id` INT DEFAULT NULL,
  `approved_by` VARCHAR(255) DEFAULT '',
  `approved_by_id` INT DEFAULT NULL,
  `approved_at` DATETIME DEFAULT NULL,
  `rejected_reason` VARCHAR(500) DEFAULT '',
  `note` TEXT DEFAULT NULL,
  `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX `idx_licenses_project` (`project_code`),
  INDEX `idx_licenses_status` (`status`),
  INDEX `idx_licenses_machine` (`machine_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
