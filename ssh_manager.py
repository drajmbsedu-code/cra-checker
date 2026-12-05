import logging
import os

import paramiko
from dotenv import load_dotenv

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class SSHManager:
    """
    Manages secure SSH connections and command execution on remote Linux servers.

    Authentication uses SSH keys or an SSH agent only. Password authentication
    is deliberately not supported so credentials never need to be stored in a
    .env file. Unknown host keys are rejected: the target host must already be
    present in the system or user known_hosts file, otherwise the connection
    is refused (paramiko.RejectPolicy).
    """
    def __init__(self, hostname, username, port=22, key_filename=None):
        self.hostname = hostname
        self.username = username
        self.port = port
        self.key_filename = key_filename
        self.client = None
        self._connect()

    def _connect(self):
        """
        Establishes an SSH connection to the remote host.

        Raises:
            paramiko.ssh_exception.SSHException: if the host key is unknown
                (not found in known_hosts) or any other SSH error occurs.
            paramiko.ssh_exception.AuthenticationException: if key/agent
                authentication fails.
        """
        try:
            logging.info(f"Attempting to connect to SSH host: {self.username}@{self.hostname}:{self.port}")
            self.client = paramiko.SSHClient()
            self.client.load_system_host_keys()
            # Refuse hosts that are not in known_hosts instead of adding them
            # automatically. AutoAddPolicy would accept any server on first
            # contact and open the connection to man-in-the-middle attacks.
            self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
            self.client.connect(
                hostname=self.hostname,
                username=self.username,
                port=self.port,
                key_filename=self.key_filename,
                timeout=10,  # Set a timeout for connection
                # Key or agent login only. No password is ever passed, so
                # paramiko falls back to the SSH agent and ~/.ssh/ keys.
                allow_agent=True,
                look_for_keys=True,
            )
            logging.info(f"Successfully connected to {self.hostname}")
        except paramiko.AuthenticationException:
            logging.error(f"Authentication failed for {self.username}@{self.hostname}. "
                          "Configure SSH key or agent authentication.")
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
        Executes a command on the remote host and returns stdout, stderr and exit code.

        Args:
            command (str): The command to execute.

        Returns:
            tuple: A tuple containing (stdout_output, stderr_output, exit_status).
                   exit_status is the exit code of the remote command, or None
                   when the command could not be executed at all.
        """
        if not self.client:
            logging.error("SSH client not connected. Cannot execute command.")
            return None, "SSH client not connected.", None

        logging.info(f"Executing command on {self.hostname}: {command}")
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=30) # Set a timeout for command execution
            stdout_output = stdout.read().decode(errors="replace").strip()
            stderr_output = stderr.read().decode(errors="replace").strip()
            exit_status = stdout.channel.recv_exit_status()
            return stdout_output, stderr_output, exit_status
        except paramiko.SSHException as e:
            logging.error(f"SSH command execution failed for '{command}' on {self.hostname}: {e}")
            return None, f"SSH command execution failed: {e}", None
        except Exception as e:
            logging.error(f"Error executing command '{command}' on {self.hostname}: {e}")
            return None, f"Error executing command: {e}", None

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

        # Classify the platform from uname -s (kernel name only). Using the
        # full uname -a output would let the hostname ('windows-gw') or WSL
        # strings flip the platform.
        stdout_uname, stderr_uname, _ = self.execute_command("uname -s")
        if stdout_uname:
            kernel_name = stdout_uname.strip().lower()
            if kernel_name.startswith("windows") or "cygwin" in kernel_name or "msys" in kernel_name:
                os_info['platform'] = "windows"
            elif kernel_name == "darwin":
                os_info['platform'] = "macos"
            elif kernel_name == "linux":
                os_info['platform'] = "linux"
            # Unknown kernel names keep the linux default and are still
            # checked against /etc/os-release below.

        # If it's not a Linux platform, no need to check /etc/os-release
        if os_info['platform'] != "linux":
            logging.info(f"Detected non-Linux platform via uname: {os_info['platform']}. Skipping /etc/os-release.")
            return os_info

        logging.info(f"Attempting to detect OS distribution on {self.hostname} using /etc/os-release...")
        stdout_os_release, stderr_os_release, _ = self.execute_command("cat /etc/os-release")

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

    REMOTE_IP = os.getenv("REMOTE_IP")
    SSH_USER = os.getenv("SSH_USER")
    REMOTE_PORT = int(os.getenv("REMOTE_PORT", "22"))
    SSH_KEY_FILE = os.getenv("SSH_KEY_FILE") or None

    if not REMOTE_IP or not SSH_USER:
        logging.error("REMOTE_IP and SSH_USER must be set in the .env file.")
        exit(1)

    ssh_manager = None
    try:
        ssh_manager = SSHManager(hostname=REMOTE_IP, username=SSH_USER, port=REMOTE_PORT, key_filename=SSH_KEY_FILE)

        stdout, stderr, exit_code = ssh_manager.execute_command("hostname")
        if stdout:
            print(f"Hostname: {stdout}")
        if stderr:
            print(f"Error checking hostname: {stderr}")

        distro = ssh_manager.get_remote_os_distribution()
        print(f"Remote OS Distribution: {distro}")

        stdout, stderr, exit_code = ssh_manager.execute_command("ls -la /tmp")
        if stdout:
            print(f"\nFiles in /tmp:\n{stdout}")
        if stderr:
            print(f"Error listing /tmp: {stderr}")

    except Exception as e:
        logging.error(f"An error occurred during SSH operations: {e}")
    finally:
        if ssh_manager:
            ssh_manager.close()
