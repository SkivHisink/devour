package android.content.pm;

public class PackageManager {
    public String[] getPackagesForUid(int uid) { return null; }
    public ApplicationInfo getApplicationInfo(String name, int flags) throws NameNotFoundException {
        throw new NameNotFoundException();
    }
    public CharSequence getApplicationLabel(ApplicationInfo info) { return ""; }
    public PackageInfo getPackageInfo(String name, int flags) throws NameNotFoundException {
        throw new NameNotFoundException();
    }

    public static class NameNotFoundException extends Exception {
        private static final long serialVersionUID = 1L;
    }
}
