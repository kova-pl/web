# Bundles static archives into ${OUTPUT} using GNU ar -M with unquoted
# relative paths (GNU binutils arlex.l rejects quoted filenames in MRI scripts,
# and relative paths within BUILD_DIR remain free of spaces).
if(NOT DEFINED OUTPUT OR NOT DEFINED AR OR NOT DEFINED BUILD_DIR)
  message(FATAL_ERROR "bundle_ar.cmake requires OUTPUT, AR, and BUILD_DIR")
endif()

file(RELATIVE_PATH rel_out "${BUILD_DIR}" "${OUTPUT}")
set(mri_lines "CREATE ${rel_out}\n")

foreach(idx RANGE 1 16)
  if(DEFINED LIB${idx} AND NOT "${LIB${idx}}" STREQUAL "")
    file(RELATIVE_PATH rel_lib "${BUILD_DIR}" "${LIB${idx}}")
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
