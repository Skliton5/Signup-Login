package in.liton.service;

import org.springframework.http.ResponseEntity;

import in.liton.dto.RegisterRequest;
import in.liton.dto.ResetPasswordRequest;

public interface UserService {
	 
	 // REGISTER
	    ResponseEntity<?> registerUser(RegisterRequest request);

	    // VERIFY ACCOUNT OTP
	    ResponseEntity<?> verifyOtp(String email, String otp);

	    // 🔐 FORGOT PASSWORD — SEND OTP
	    ResponseEntity<?> sendResetOtp(String email);

	    // 🔐 RESET PASSWORD
	    ResponseEntity<?> resetPassword(ResetPasswordRequest request);

}
