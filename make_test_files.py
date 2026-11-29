import os

FOLDER = "test_folder"

def make_test_files(count=50):
    os.makedirs(FOLDER, exist_ok=True)

    for i in range(1, count + 1):
        # Alternate between .txt and .csv files
        if i % 2 == 0:
            path = os.path.join(FOLDER, f"notes_{i}.txt")
            content = f"Meeting notes number {i}.\n" + \
                      "Discussed project deadlines and budget updates.\n" * 40
        else:
            path = os.path.join(FOLDER, f"data_{i}.csv")
            content = "id,name,score\n" + \
                      "".join(f"{n},student{n},{n * 3 % 100}\n" for n in range(60))

        with open(path, "w") as f:
            f.write(content)

    print(f"Created {count} files in '{FOLDER}'")


if __name__ == "__main__":
    make_test_files()