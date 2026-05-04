executable('compilation_check', ['src/compile_checker.cpp'],
    cpp_pch: 'pch/compiler_checker.hpp',
    include_directories: [common_inc, recycle_pool_inc]
)

eventfd_notifier_test = executable('eventfd_notifier_test',
    ['src/eventfd_notifier_test.cpp'],
    include_directories: [common_inc]
)

test('eventfd_notifier_test', eventfd_notifier_test)
