import pandas as pd
import numpy as np
import re
import pefile

# --- PART 1: URL FEATURES (Must match train_url_model.py) ---
def extract_url_features(url):
    def get_url_length(url): return len(str(url))
    def count_dots(url): return str(url).count('.')
    def count_hyphens(url): return str(url).count('-')
    def count_at(url): return str(url).count('@')
    def count_slashes(url): return str(url).count('/')
    def count_q(url): return str(url).count('?')
    def has_ip(url):
        return 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', str(url)) else 0

    features = [
        get_url_length(url),
        count_dots(url),
        count_hyphens(url),
        count_at(url),
        count_slashes(url),
        count_q(url),
        has_ip(url)
    ]
    return np.array(features).reshape(1, -1)

# --- PART 2: FILE FEATURES (Matches malware_pe_headers.csv) ---
def extract_file_features(file_path, feature_list):
    pe = None
    try:
        pe = pefile.PE(file_path)
        data = {}

        # 1. DOS Header Features
        if hasattr(pe, 'DOS_HEADER'):
            data['e_cblp'] = pe.DOS_HEADER.e_cblp
            data['e_cp'] = pe.DOS_HEADER.e_cp
            data['e_cparhdr'] = pe.DOS_HEADER.e_cparhdr
            data['e_maxalloc'] = pe.DOS_HEADER.e_maxalloc
            data['e_sp'] = pe.DOS_HEADER.e_sp
            data['e_lfanew'] = pe.DOS_HEADER.e_lfanew

        # 2. File Header Features
        if hasattr(pe, 'FILE_HEADER'):
            data['NumberOfSections'] = pe.FILE_HEADER.NumberOfSections
            data['CreationYear'] = 2024 # Placeholder
            data['Machine'] = pe.FILE_HEADER.Machine
            data['SizeOfOptionalHeader'] = pe.FILE_HEADER.SizeOfOptionalHeader
            data['Characteristics'] = pe.FILE_HEADER.Characteristics

        # 3. Optional Header Features
        if hasattr(pe, 'OPTIONAL_HEADER'):
            data['MajorLinkerVersion'] = pe.OPTIONAL_HEADER.MajorLinkerVersion
            data['MinorLinkerVersion'] = pe.OPTIONAL_HEADER.MinorLinkerVersion
            data['SizeOfCode'] = pe.OPTIONAL_HEADER.SizeOfCode
            data['SizeOfInitializedData'] = pe.OPTIONAL_HEADER.SizeOfInitializedData
            data['SizeOfUninitializedData'] = pe.OPTIONAL_HEADER.SizeOfUninitializedData
            data['AddressOfEntryPoint'] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            data['BaseOfCode'] = pe.OPTIONAL_HEADER.BaseOfCode
            try:
                data['BaseOfData'] = pe.OPTIONAL_HEADER.BaseOfData
            except AttributeError:
                data['BaseOfData'] = 0
            
            data['ImageBase'] = pe.OPTIONAL_HEADER.ImageBase
            data['SectionAlignment'] = pe.OPTIONAL_HEADER.SectionAlignment
            data['FileAlignment'] = pe.OPTIONAL_HEADER.FileAlignment
            data['MajorOperatingSystemVersion'] = pe.OPTIONAL_HEADER.MajorOperatingSystemVersion
            data['MinorOperatingSystemVersion'] = pe.OPTIONAL_HEADER.MinorOperatingSystemVersion
            data['MajorImageVersion'] = pe.OPTIONAL_HEADER.MajorImageVersion
            data['MinorImageVersion'] = pe.OPTIONAL_HEADER.MinorImageVersion
            data['MajorSubsystemVersion'] = pe.OPTIONAL_HEADER.MajorSubsystemVersion
            data['MinorSubsystemVersion'] = pe.OPTIONAL_HEADER.MinorSubsystemVersion
            data['SizeOfImage'] = pe.OPTIONAL_HEADER.SizeOfImage
            data['SizeOfHeaders'] = pe.OPTIONAL_HEADER.SizeOfHeaders
            data['CheckSum'] = pe.OPTIONAL_HEADER.CheckSum
            data['Subsystem'] = pe.OPTIONAL_HEADER.Subsystem
            data['DllCharacteristics'] = pe.OPTIONAL_HEADER.DllCharacteristics
            data['SizeOfStackReserve'] = pe.OPTIONAL_HEADER.SizeOfStackReserve
            data['SizeOfStackCommit'] = pe.OPTIONAL_HEADER.SizeOfStackCommit
            data['SizeOfHeapReserve'] = pe.OPTIONAL_HEADER.SizeOfHeapReserve
            data['SizeOfHeapCommit'] = pe.OPTIONAL_HEADER.SizeOfHeapCommit
            data['LoaderFlags'] = pe.OPTIONAL_HEADER.LoaderFlags
            data['NumberOfRvaAndSizes'] = pe.OPTIONAL_HEADER.NumberOfRvaAndSizes

        # 4. Construct Final Feature Vector
        final_features = []
        for feature in feature_list:
            if feature in data:
                final_features.append(data[feature])
            else:
                final_features.append(0)

        return np.array(final_features).reshape(1, -1)

    except Exception as e:
        print(f"Error parsing PE file: {e}")
        return None
    
    finally:
        # CRITICAL FIX: Always close the file handle, 
        # otherwise Windows locks the file and we can't delete it.
        if pe:
            pe.close()