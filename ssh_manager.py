import paramiko
import logging
import os
from dotenv import load_dotenv

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class SSHManager:
    """
    Manages secure SSH connections and command execution on remote Linux servers.
    """
    def __init__(self, hostname, username, password=None, port=22):
        self.hostname = hostname
        self.username = username
        self.password = password
        self.port = port
        self.client = None
        self._connect()

    def _connect(self):
        """
        Establishes an SSH connection to the remote host.
        Handles connection errors gracefully.
        """
        try:
            logging.info(f"Attempting to connect to SSH host: {self.username}@{self.hostname}:{self.port}")
            self.client = paramiko.SSHClient()
            self.client.load_system_host_keys()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=self.hostname,
                username=self.username,
                password=self.password,
                port=self.port,
                timeout=10 # Set a timeout for connection
            )
            logging.info(f"Successfully connected to {self.hostname}")
        except paramiko.AuthenticationException:
            logging.error(f"Authentication failed for {self.username}@{self.hostname}.")
            self.client = None
            raise
        except paramiko.SSHException as e:
            logging.error(f"SSH error during connection to {self.hostname}: {e}")
            self.client = None
            raise
        except Exception as e:
            logging.error(f"Could not establish SSH connection to {self.hostname}: {e}")
            self.client = None
            raise

    def execute_command(self, command):
        """
        Executes a command on the remote host and returns stdout and stderr.

        Args:
            command (str): The command to execute.

        Returns:
            tuple: A tuple containing (stdout_output, stderr_output) or (None, None) if connection fails.
        """
        if not self.client:
            logging.error("SSH client not connected. Cannot execute command.")
            return None, "SSH client not connected."

        logging.info(f"Executing command on {self.hostname}: {command}")
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=30) # Set a timeout for command execution
            stdout_output = stdout.read().decode().strip()
            stderr_output = stderr.read().decode().strip()
            return stdout_output, stderr_output
        except paramiko.SSHException as e:
            logging.error(f"SSH command execution failed for '{command}' on {self.hostname}: {e}")
            return None, f"SSH command execution failed: {e}"
        except Exception as e:
            logging.error(f"Error executing command '{command}' on {self.hostname}: {e}")
            return None, f"Error executing command: {e}"

    def get_remote_os_distribution(self):
        """
        Detects the remote operating system distribution and platform by reading /etc/os-release.

        Returns:
            dict: A dictionary containing:
                  - 'id': Primary OS ID (e.g., 'debian', 'ubuntu'), 'default' if not found.
                  - 'id_like': A list of IDs this OS is "like" (e.g., ['debian', 'ubuntu']), empty list if not found.
                  - 'platform': General platform ('linux', 'windows', 'macos'), 'linux' by default.
        """
        os_info = {'id': 'default', 'id_like': [], 'platform': 'linux'} # Default to linux

        # First, try to get platform from uname -a for broader classification (e.g., Windows)
        stdout_uname, stderr_uname = self.execute_command("uname -a")
        if stdout_uname:
            uname_output = stdout_uname.lower()
            if "windows" in uname_output or "microsoft" in uname_output: # Covers WSL/Cygwin that might also report linux
                os_info['platform'] = "windows"
            elif "darwin" in uname_output:
                os_info['platform'] = "macos"
            elif "linux" in uname_output: # Explicitly confirm Linux for os-release check
                os_info['platform'] = "linux"
        
        # If it's not a Linux platform, no need to check /etc/os-release
        if os_info['platform'] != "linux":
            logging.info(f"Detected non-Linux platform via uname: {os_info['platform']}. Skipping /etc/os-release.")
            return os_info

        logging.info(f"Attempting to detect OS distribution on {self.hostname} using /etc/os-release...")
        stdout_os_release, stderr_os_release = self.execute_command("cat /etc/os-release")

        if stderr_os_release and "No such file or directory" not in stderr_os_release:
            logging.warning(f"Could not read /etc/os-release on {self.hostname}. Stderr: {stderr_os_release}")
            # Keep defaults, but log.
        elif not stdout_os_release:
            logging.warning(f"Empty output when reading /etc/os-release on {self.hostname}.")
            # Keep defaults, but log.
        else:
            for line in stdout_os_release.splitlines():
                if line.startswith("ID="):
                    os_info['id'] = line.split("=")[1].strip('"').lower()
                elif line.startswith("ID_LIKE="):
                    # ID_LIKE can be space-separated, e.g., "debian ubuntu"
                    os_info['id_like'] = [x.strip().lower() for x in line.split("=")[1].strip('"').split()]
        
        logging.info(f"Detected OS Info: {os_info}")
        return os_info

    def close(self):
        """
        Closes the SSH connection.
        """
        if self.client:
            self.client.close()
            logging.info(f"SSH connection to {self.hostname} closed.")
            self.client = None

if __name__ == "__main__":
    load_dotenv() # Load environment variables from .env file

    # Get SSH credentials from environment variables
    REMOTE_IP = os.getenv("REMOTE_IP")
    SSH_USER = os.getenv("SSH_USER")
    SSH_PASS = os.getenv("SSH_PASS") # SSH_PASS can be None if using key-based auth or agent

    if not REMOTE_IP or not SSH_USER:
        logging.error("REMOTE_IP and SSH_USER must be set in the .env file.")
        exit(1)

    ssh_manager = None
    try:
        # Example usage:
        ssh_manager = SSHManager(hostname=REMOTE_IP, username=SSH_USER, password=SSH_PASS)

        # Test command 1: Check hostname
        stdout, stderr = ssh_manager.execute_command("hostname")
        if stdout:
            print(f"Hostname: {stdout}")
        if stderr:
            print(f"Error checking hostname: {stderr}")

        # Test command 2: Get OS Distribution
        distro = ssh_manager.get_remote_os_distribution()
        print(f"Remote OS Distribution: {distro}")

        # Test command 3: List files in /tmp (safe command)
        stdout, stderr = ssh_manager.execute_command("ls -la /tmp")
        if stdout:
            print(f"\nFiles in /tmp:\n{stdout}")
        if stderr:
            print(f"Error listing /tmp: {stderr}")

    except Exception as e:
        logging.error(f"An error occurred during SSH operations: {e}")
    finally:
        if ssh_manager:
            ssh_manager.close()