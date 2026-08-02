package com.example.hellospringsecurity.security.principal;

import com.example.hellospringsecurity.model.entity.User;
import com.example.hellospringsecurity.model.repository.IUserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.List;

@Service
@RequiredArgsConstructor
public class UserDetailServiceCustom implements UserDetailsService {
    private final IUserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username).orElseThrow(() -> new UsernameNotFoundException(username));
        Collection<GrantedAuthority> getAuthoritiesByUsername =
                List.of(new SimpleGrantedAuthority(user.getRole()));

        return UserPrincipal.builder()
                .user(user)
                .authorities(getAuthoritiesByUsername)
                .build();
    }

}
