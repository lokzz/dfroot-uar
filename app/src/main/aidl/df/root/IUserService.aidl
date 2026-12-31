package df.root;

interface IUserService {
    void destroy() = 16777114;
    void exit() = 1;
    String install(String apkPath) = 2;
    String runDetached(String args) = 3;
    String readLogTail() = 4;
    String suCheck() = 5;
    String installUhid(String apkPath) = 6;
    String runUhid(String managerPackage) = 7;
}
