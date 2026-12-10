# Lab: Username enumeration via different responses
- **Lab Link:** [PortSwigger Academy](https://portswigger.net/web-security/learning-paths/authentication-vulnerabilities/password-based-vulnerabilities/authentication/password-based/lab-username-enumeration-via-different-responses)
- **Level:** Apprentice
- **Vulnerability:** Username Enumeration / Brute-Force
- **CWE:** [CWE-204: Observable Response Discrepancy](https://cwe.mitre.org/data/definitions/204.html)
- **OWASP:** A07:2021 – Identification and Authentication Failures

---

## Lab Description
This lab is vulnerable to username enumeration and password brute-force attacks. It contains an account with a predictable username and password. To solve the lab, we must enumerate a valid username, brute-force that user's password, and access their account page.

---

> [!NOTE]
> **Tooling Note:**  
> In this write-up, I am using **[opensuite](https://github.com/open-web-security/open-suite/)** (an open-source project inspired by Burp Suite) to leverage its Intruder capabilities without the heavy request-throttling imposed by Burp Suite Community Edition.  
> You can also use **Burp Suite Professional**, the **Turbo Intruder** extension, or an automation script instead.
>
> The wordlists used in this lab are provided by PortSwigger Academy.

---

## 1. Analysis

- **Vulnerable Feature:** The login functionality (`POST /login`).
- **Detection & Observable Discrepancy:**
  - When submitting a login request with an invalid username, the server responds with the error message `"Invalid username"`.
  - When submitting a login request with a valid username but an incorrect password, the server responds with a different error message: `"Incorrect password"`.
  - Additionally, a successful login typically results in an HTTP `302 Found` redirect rather than a `200 OK` error page.

Because the application leaks whether a username exists through distinct error messages (and corresponding differences in response length), an attacker can decouple the attack into two phases: first enumerating a valid username, and then brute-forcing its password.

---

## 2. Exploitation

### Step 1: Testing the login behavior
First, we submit a login request with an arbitrary username and password to observe the baseline error response.

- **Request:**
  ```http
  POST /login HTTP/1.1

  username=administrator&password=123456
  ```
- **Result:** The server returns `"Invalid username"`. This confirms that the application distinguishes between an unrecognized username and an incorrect password, giving us an oracle for username enumeration.

![Step 1](images/step1.png)

---

### Step 2: Enumerating a valid username
Next, we use Intruder to iterate through the provided username wordlist and look for any response that differs from the baseline `"Invalid username"` message.

- **Intruder / Opensuite Configuration:**
  - **Attack Type:** `Sniper`
  - **Payload Marker:** Set on the `username` parameter (`username=§administrator§&password=123456`).
  - **Payload Options:** Load the provided `username` wordlist.
  - **Detection:** Sort the responses by `Content-Length` (since `"Incorrect password"` has a different byte length than `"Invalid username"`).
- **Result:** The request with the username `americas` stands out with a `Content-Length` of `3351` (compared to `3349` for all other entries) and returns `"Incorrect password"`.  
  $\Rightarrow$ This confirms that `americas` is a valid account.

![Step 2](images/step2.png)

---

### Step 3: Brute-forcing the password for `americas`
With the valid username `americas` identified, we now test candidates from the provided password wordlist to find the matching password.

- **Intruder / Opensuite Configuration:**
  - **Attack Type:** `Sniper`
  - **Payload Marker:** Set on the `password` parameter (`username=americas&password=§123456§`).
  - **Payload Options:** Load the provided `password` wordlist.
  - **Detection:** Sort the responses by `Status Code`, as a successful authentication triggers an HTTP `302` redirect to the user's account page.
- **Result:** The request using the password `letmein` returns an HTTP `302` status code.  
  $\Rightarrow$ The password for `americas` is confirmed to be `letmein`.

![Step 3](images/step3.png)

---

### Step 4: Logging in as `americas`
With the recovered credentials (`americas` / `letmein`):
1. Navigate to the `/login` endpoint.
2. Submit `username=americas&password=letmein`.
3. The application authenticates the session and redirects to the account page, updating the lab banner to **Solved**.

![Step 4](images/step4.png)

---

## 3. Impact
- **Account Enumeration:** Distinct error messages allow attackers to reliably confirm which usernames exist in the system.
- **Unauthorized Account Access:** Combined with the lack of rate limiting or account lockout, an attacker can brute-force weak passwords to compromise user accounts, leading to loss of confidentiality and integrity.
- **Privilege Escalation:** If a privileged or administrative account is enumerated and compromised, the attacker may gain full control over the application.

---

## 4. Remediation
- **Generic Error Messages:** Return a uniform, non-descriptive error message (e.g., `"Invalid username or password"`) for all failed login attempts, ensuring identical HTTP status codes and response lengths regardless of whether the username exists.
- **Rate Limiting & Account Lockout:** Implement progressive delays, CAPTCHA challenges, or temporary account lockouts after a threshold of consecutive failed login attempts to mitigate automated brute-force attacks.
- **Strong Password Policy & MFA:** Enforce minimum password complexity/length requirements to prevent predictable credentials, and require Multi-Factor Authentication (MFA) as an additional layer of defense.
