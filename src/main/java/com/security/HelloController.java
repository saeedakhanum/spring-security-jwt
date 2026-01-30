package com.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

	@Autowired
	private AuthenticationManager authenticationManager;
	
	@Autowired
	private JwtUtils jwtUtils;

	// @PreAuthorize("hasRole('USER')")
	@PreAuthorize("hasAnyRole('USER','ADMIN')")
	@GetMapping("/hello")
	public String sayHello() {
		return "Hello";
	}

	@GetMapping("/admin/hello")
	public String sayAdminHello() {
		return "Hello Admin";
	}

	@GetMapping("/user/hello")
	public String sayUserHello() {
		return "Hello User";
	}

	@PostMapping("/signin")
	public String login(@RequestBody LoginRequest loginRequest) {
		Authentication authentication=null;
		try {
			authentication=authenticationManager.authenticate(
					new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword())
					);
					
		}catch(AuthenticationException ex) {
			ex.printStackTrace();
		}
		SecurityContextHolder.getContext().setAuthentication(authentication);
		UserDetails userDetails=(UserDetails)authentication.getPrincipal();
		return jwtUtils.generateJwtTokenFromUsername(userDetails);
	}
}
