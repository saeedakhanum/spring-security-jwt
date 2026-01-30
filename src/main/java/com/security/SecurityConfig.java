package com.security;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.JdbcUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

	@Autowired
	private DataSource dataSource;
	
	@Autowired
	private AuthTokenFilter authTokenFilter;

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http) {
		return http.csrf(csrf->csrf.disable())
				.authorizeHttpRequests(
						authorizeRequest -> authorizeRequest.requestMatchers("/admin/**").hasRole("ADMIN")
								.requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")
								.requestMatchers("/signin").permitAll()
								.anyRequest().authenticated())
				.addFilterBefore(authTokenFilter, UsernamePasswordAuthenticationFilter.class)
				//.httpBasic(Customizer.withDefaults()).build();
				.build();

	}

	// UserDetailsService: interface to load the user information
	// information can beloaded from the file or from db or in memory;

	// UsersDetails:interface to represents the user information like name,
	// email,password

	@Bean
	public UserDetailsService userDetailsService() {
		UserDetails user1 = User.withUsername("user1")
				// .password("{noop}password1")
				.password(passwordEncoder().encode("password1")).roles("USER") // ROLE_USER
				.build();
		UserDetails user2 = User.withUsername("user2")
				// .password("{noop}password2")
				.password(passwordEncoder().encode("password2")).roles("USER") // ROLE_USER
				.build();
		UserDetails admin = User.withUsername("admin")
				// .password("{noop}adminPassword")
				.password(passwordEncoder().encode("adminPassword")).roles("ADMIN") // ROLE_ADMIN
				.build();
		// return new InMemoryUserDetailsManager(user1, user2, admin);
		JdbcUserDetailsManager userDetailsManager = new JdbcUserDetailsManager(dataSource);
		if (!userDetailsManager.userExists(user1.getUsername())) {
			userDetailsManager.createUser(user1);
		}
		if (!userDetailsManager.userExists(user2.getUsername())) {
			userDetailsManager.createUser(user2);
		}

		if (!userDetailsManager.userExists(admin.getUsername())) {
			userDetailsManager.createUser(admin);
		}
		return userDetailsManager;
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

	@Bean
	public AuthenticationManager authenticationManager(AuthenticationConfiguration builder) {
		return builder.getAuthenticationManager();
	}
}
