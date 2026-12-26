"""Print the last release's commits (run by maintainers)."""
import subprocess


def main():
    out = subprocess.run(["git", "log", "--oneline", "-20"], capture_output=True, text=True, check=True)
    print(out.stdout)


if __name__ == "__main__":
    main()
