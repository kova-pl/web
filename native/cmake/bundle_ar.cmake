# Bundles static archives into ${OUTPUT} using GNU ar -M with unquoted
# relative paths (GNU binutils arlex.l rejects quoted filenames in MRI scripts,
# and relative paths within BUILD_DIR remain free of spaces).
if(NOT DEFINED OUTPUT OR NOT DEFINED AR OR NOT DEFINED BUILD_DIR OR NOT DEFINED LIBS)
  message(FATAL_ERROR "bundle_ar.cmake requires OUTPUT, AR, BUILD_DIR, and LIBS")
endif()

file(RELATIVE_PATH rel_out "${BUILD_DIR}" "${OUTPUT}")
set(mri_lines "CREATE ${rel_out}\n")

string(REPLACE "|" ";" lib_list "${LIBS}")
foreach(lib IN LISTS lib_list)
  if(NOT "${lib}" STREQUAL "")
    file(RELATIVE_PATH rel_lib "${BUILD_DIR}" "${lib}")
    string(APPEND mri_lines "ADDLIB ${rel_lib}\n")
  endif()
endforeach()

string(APPEND mri_lines "SAVE\nEND\n")
set(mri_path "${BUILD_DIR}/bundle.mri")
file(WRITE "${mri_path}" "${mri_lines}")

execute_process(
  COMMAND "${AR}" -M
  INPUT_FILE "${mri_path}"
  WORKING_DIRECTORY "${BUILD_DIR}"
  RESULT_VARIABLE ar_rc
)
if(NOT ar_rc EQUAL 0)
  message(FATAL_ERROR "ar -M failed with exit code ${ar_rc}")
endif()
