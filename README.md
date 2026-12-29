# Student Attendance Tracker

## Run the server
    pip install -r requirements.txt
    python app.py
Note the admin password (shown once) and the device key.
On the laptop, find its Wi-Fi IP (`ipconfig` or `ifconfig`) and open http://THAT-IP:5000.
Allow Python through the firewall on your private network.

## Wiring (MFRC522 -> ESP32)
SDA 5, SCK 18, MOSI 23, MISO 19, RST 22, GND GND, 3.3V 3V3 (never 5V).
Green LED 25 and red LED 26 (each with a 220 ohm resistor to GND). Active buzzer 27.

## Flash the ESP32
Open esp32_scanner/esp32_scanner.ino in Arduino IDE, fill in the Wi-Fi name, password, server IP and device key, then upload.
The ESP32 needs 2.4 GHz Wi-Fi, and laptop, phones and ESP32 must share the network.

## Demo
1. Sign in and tap a new card; its ID appears above "Add a student".
2. Add the student, start a class, tap the card.
3. For QR, show the code and scan it with a phone. The student signs in and is marked.

## Limits
Plain HTTP: use only on a private demo network, with dummy passwords.
A card or a fresh QR link can still be shared with a friend.
To reset everything, delete attendance.db.
