package nl.digid.jwt;

import org.jspecify.annotations.Nullable;
import org.springframework.security.core.GrantedAuthority;


public enum Authority implements GrantedAuthority {
    MAG_MIDDELEN_BEHEREN,
    MAG_EIGEN_MIDDELEN_BEHEREN,
    MAG_MIDDELEN_INZIEN,
    MAG_EIGEN_MIDDELEN_INZIEN; //etc.

    @Override
    public @Nullable String getAuthority() {
        return this.toString();
    }
}
