import pandas as pd

# 1. Load the dataset
# Make sure the file name matches exactly what you downloaded
df = pd.read_csv('dataset/malicious_phish.csv')

# 2. Inspect the first 5 rows to see what the data looks like
print("--- FIRST 5 ROWS ---")
print(df.head())

# 3. Check how balanced the data is
# We want to know how many 'benign' (safe) vs 'phishing' examples we have.
print("\n--- CLASS DISTRIBUTION ---")
print(df['type'].value_counts())

# 4. Check for missing values (Empty rows break AI models)
print("\n--- MISSING VALUES ---")
print(df.isnull().sum())